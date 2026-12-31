package kernel

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
)

const tunPath = "/usr/sbin:/usr/bin:/sbin:/bin"

var inspectTunHost = readTunHost

func parseTunAddr(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() != 24 || p.Addr().As4()[3] != 1 {
		return netip.Prefix{}, errors.New("Tsubasa TUN 仅支持私有 IPv4 网段的首个地址，如 10.9.0.1/24")
	}
	return p, nil
}

func tunName(p netip.Prefix) string {
	ip := p.Addr().As4()
	return fmt.Sprintf("flyx%x", ip[:3])
}

type tunHost struct {
	devices map[string]bool
	routes  []netip.Prefix
}

func (h tunHost) available(p netip.Prefix) bool {
	if h.devices[tunName(p)] {
		return false
	}
	for _, used := range h.routes {
		if used.Overlaps(p) {
			return false
		}
	}
	return true
}

func (h tunHost) pick(exclude []string) (netip.Prefix, error) {
	for _, raw := range exclude {
		p, err := parseTunAddr(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		h.routes = append(h.routes, p)
	}
	for _, pool := range [][2]byte{{10, 213}, {10, 91}, {172, 29}, {192, 168}} {
		for i := range 256 {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{pool[0], pool[1], byte(i), 1}), 24)
			if h.available(p) {
				return p, nil
			}
		}
	}
	return netip.Prefix{}, errors.New("无可用的 Tsubasa TUN 网段，请检查节点私有网络路由或更换节点")
}

func PickTsubasaTun(exclude []string) (string, error) {
	host, err := inspectTunHost()
	if err != nil {
		return "", err
	}
	addr, err := host.pick(exclude)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

type tunGateway struct {
	addr     netip.Prefix
	ready    chan struct{}
	after    <-chan struct{}
	natReady bool
}

func checkTunBinary(path string) error {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return errors.New("已校验的 Tsubasa 安装目录缺少可执行的 tsubasa-tun，请更换正式版本或重新安装")
	}
	return checkRunnable(path)
}

func (m *Manager) checkTunStart(inst *instance, path string, specs []ProcessSpec) error {
	if err := checkTunBinary(path); err != nil {
		return err
	}
	host, err := inspectTunHost()
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return host.checkApply(specs, inst.procs)
}

func (p *process) configureTsubasa(spec ProcessSpec) {
	var ready func()
	if spec.Bin == tsubasaTunBin {
		addr, _ := parseTunAddr(spec.Args[7])
		p.tun = &tunGateway{addr: addr, ready: make(chan struct{})}
		p.env = append(p.env, "PATH="+tunPath)
		ready = sync.OnceFunc(func() { close(p.tun.ready) })
	}
	password := spec.Env["TSUBASA_PASSWORD"]
	p.onLine = func(line string) bool {
		if ready != nil {
			switch {
			case strings.Contains(line, "netcfg: gateway on"):
				p.tun.natReady = true
			case p.tun.natReady && strings.Contains(line, "tsubasa-tun server [udp]:"):
				p.mu.Lock()
				p.running, p.lastErr = true, ""
				p.mu.Unlock()
				ready()
			}
		}
		return strings.Contains(line, password) || strings.Contains(line, "tsubasa://")
	}
}

func (host tunHost) check(addr netip.Prefix) error {
	if !host.available(addr) {
		return fmt.Errorf("Tsubasa TUN 网段 %s 或设备 %s 已被占用，请检查节点路由或重新创建入站", addr.Masked(), tunName(addr))
	}
	return nil
}

func (host tunHost) checkApply(specs []ProcessSpec, active []*process) error {
	owned := make(map[netip.Prefix]bool)
	for _, p := range active {
		if p.tun != nil {
			owned[p.tun.addr], _, _, _, _ = p.snapshot()
		}
	}
	for _, spec := range specs {
		if spec.Bin != tsubasaTunBin {
			continue
		}
		addr, _ := parseTunAddr(spec.Args[7])
		if !owned[addr] {
			if err := host.check(addr); err != nil {
				return err
			}
		}
	}
	return nil
}
