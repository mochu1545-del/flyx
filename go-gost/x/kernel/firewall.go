package kernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type firewallPort struct {
	Listen  string
	Network string
	Port    int
}

type firewallRunner func(ctx context.Context, tool, stdin string, args ...string) (string, error)

func reconcileFirewall(baseDir string, desired []firewallPort, run firewallRunner) error {
	ports := make(map[firewallPort]bool)
	for _, p := range desired {
		p.Listen = publicInboundListen(p.Listen)
		if p.Listen == "" || (p.Network != "udp" && p.Network != "tcp") || p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("无效的入站防火墙端口 %v", p)
		}
		ports[p] = true
		if p.Listen == "::" {
			p.Listen = "0.0.0.0"
			ports[p] = true
		}
	}

	path := filepath.Join(baseDir, "firewall.owner")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if len(ports) == 0 {
			return nil
		}
		if err := os.MkdirAll(baseDir, 0700); err != nil {
			return err
		}
		key := make([]byte, 16)
		rand.Read(key)
		data = []byte(hex.EncodeToString(key))
		if err := writeFileAtomic(path, data, 0600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	owner := string(data)
	if _, err := hex.DecodeString(owner); err != nil || len(owner) != 32 {
		return fmt.Errorf("防火墙标识文件损坏，请检查 %s", path)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var errs []error
	available := make(map[string]bool)
	for _, tool := range []string{"iptables", "ip6tables", "nft"} {
		var err error
		if tool == "nft" {
			err = reconcileNft(ctx, run, available, owner, ports)
		} else {
			err = reconcileIPTables(ctx, run, tool, owner, ports)
		}
		if errors.Is(err, exec.ErrNotFound) {
			continue
		}
		available[tool] = true
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(available) == 0 {
		return errors.New("未找到 iptables 或 nft，请手动检查节点防火墙")
	}
	if !available["nft"] {
		for p := range ports {
			if p.family() == "ip" && !available["iptables"] || p.family() == "ip6" && !available["ip6tables"] {
				errs = append(errs, errors.New("当前地址族缺少防火墙命令，请检查 iptables 和 ip6tables"))
				break
			}
		}
	}
	return errors.Join(errs...)
}

type firewallRule struct {
	spec   string
	handle string
}

type firewallChain struct {
	family, table, name string
	drop                bool
	rules               []firewallRule
}

func (p firewallPort) family() string {
	if strings.Contains(p.Listen, ":") {
		return "ip6"
	}
	return "ip"
}

func (c firewallChain) match(p firewallPort) string {
	addr := p.Listen
	wildcard := addr == "::" || addr == "0.0.0.0"
	if c.table == "" {
		dst := ""
		if !wildcard {
			dst = fmt.Sprintf("-d %s/%d ", addr, netip.MustParseAddr(addr).BitLen())
		}
		return fmt.Sprintf("-A INPUT %s-p %s -m %s --dport %d", dst, p.Network, p.Network, p.Port)
	}
	dst := ""
	if !wildcard {
		dst = p.family() + " daddr " + addr + " "
	} else if c.family == "inet" {
		if p.family() == "ip" {
			dst = "meta nfproto 2 "
		} else {
			dst = "meta nfproto 10 "
		}
	}
	return fmt.Sprintf("%s%s dport %d", dst, p.Network, p.Port)
}

func (c firewallChain) managedRuleSpec(owner, match string) string {
	tag := "flyx-" + owner[:12] + "-" + hashString(owner + " " + c.family + " " + c.table + " " + c.name + " " + match)[:24]
	if c.table == "" {
		return match + " -m comment --comment " + tag + " -j ACCEPT"
	}
	return match + " accept comment " + strconv.Quote(tag)
}

func (c firewallChain) plan(owner string, ports map[firewallPort]bool) (remove []firewallRule, add []string, err error) {
	var manual, owned []firewallRule
	marker := " accept comment "
	if c.table == "" {
		marker = " -m comment --comment "
	}
	for _, r := range c.rules {
		if match, _, ok := strings.Cut(r.spec, marker); ok && c.managedRuleSpec(owner, match) == r.spec {
			owned = append(owned, r)
		} else {
			manual = append(manual, r)
		}
	}
	want := make(map[string]bool)
	if c.drop {
		for p := range ports {
			if c.family != "inet" && c.family != p.family() {
				continue
			}
			skip, conflict := c.check(manual, p)
			if conflict {
				err = errors.Join(err, fmt.Errorf("%s %s 的 %s/%s 已有访问限制，请手动检查防火墙", c.family, c.name, net.JoinHostPort(p.Listen, strconv.Itoa(p.Port)), p.Network))
			} else if !skip {
				want[c.managedRuleSpec(owner, c.match(p))] = true
			}
		}
	}
	for _, r := range owned {
		if want[r.spec] {
			delete(want, r.spec)
		} else {
			remove = append(remove, r)
		}
	}
	for spec := range want {
		add = append(add, spec)
	}
	return remove, add, err
}
