package kernel

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func hasTunTool(name string) bool {
	for _, dir := range filepath.SplitList(tunPath) {
		path := filepath.Join(dir, name)
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && unix.Access(path, unix.X_OK) == nil {
			return true
		}
	}
	return false
}

func readTunHost() (tunHost, error) {
	var caps [2]unix.CapUserData
	if err := unix.Capget(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &caps[0]); err != nil || caps[0].Effective&(1<<unix.CAP_NET_ADMIN) == 0 {
		return tunHost{}, errors.New("Tsubasa TUN 需要 Linux CAP_NET_ADMIN 权限")
	}
	tun, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return tunHost{}, fmt.Errorf("Tsubasa TUN 需要可用的 /dev/net/tun: %w", err)
	}
	info, err := tun.Stat()
	tun.Close()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return tunHost{}, errors.New("Tsubasa TUN 需要 /dev/net/tun 字符设备")
	}
	if err := unix.Access("/proc/sys/net/ipv4/ip_forward", unix.R_OK|unix.W_OK); err != nil {
		return tunHost{}, fmt.Errorf("Tsubasa TUN 网关无法管理 IPv4 转发: %w", err)
	}
	if !hasTunTool("ip") || !hasTunTool("sysctl") || (!hasTunTool("iptables") && !hasTunTool("nft")) {
		return tunHost{}, errors.New("Tsubasa TUN 网关需要节点支持 ip、sysctl 和 iptables 或 nft")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return tunHost{}, fmt.Errorf("读取 TUN 节点网卡失败: %w", err)
	}
	host := tunHost{devices: map[string]bool{}}
	for _, device := range interfaces {
		host.devices[device.Name] = true
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return tunHost{}, fmt.Errorf("读取 TUN 节点地址失败: %w", err)
	}
	for _, addr := range addresses {
		if p, err := netip.ParsePrefix(addr.String()); err == nil && p.Addr().Is4() {
			host.routes = append(host.routes, p)
		}
	}
	// RT_FILTER_TABLE with an unspecified table includes local and policy routes.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return tunHost{}, fmt.Errorf("读取 TUN 节点 IPv4 路由失败: %w", err)
	}
	hasDefault := false
	for _, route := range routes {
		if gateway, ok := netip.AddrFromSlice(route.Gw); ok && gateway.Unmap().Is4() {
			host.routes = append(host.routes, netip.PrefixFrom(gateway.Unmap(), 32))
		}
		if route.Dst != nil {
			p, err := netip.ParsePrefix(route.Dst.String())
			if err != nil || !p.Addr().Is4() {
				return tunHost{}, errors.New("无法识别 TUN 节点的 IPv4 路由")
			}
			if p.Bits() > 0 {
				host.routes = append(host.routes, p)
				continue
			}
		}
		if route.Table == unix.RT_TABLE_MAIN && route.Type == unix.RTN_UNICAST && route.LinkIndex > 0 && route.Flags&unix.RTNH_F_LINKDOWN == 0 {
			hasDefault = true
		}
	}
	if !hasDefault {
		return tunHost{}, errors.New("Tsubasa TUN 网关需要可用的 IPv4 默认路由")
	}
	return host, nil
}
