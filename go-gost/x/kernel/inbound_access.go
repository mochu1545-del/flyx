package kernel

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"
)

func publicInboundListen(raw string) string {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return ip.String()
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 0 || b[0] >= 240 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) {
			return ""
		}
	}
	return ip.String()
}

func (s *sniMux) firewallListener() (firewallPort, map[int]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled || !s.cfg.AutoFirewall || !s.running || s.ln == nil || s.cfg.FallbackTarget != "" {
		return firewallPort{}, nil
	}
	addr, ok := s.ln.Addr().(*net.TCPAddr)
	if !ok {
		return firewallPort{}, nil
	}
	listen := publicInboundListen(addr.IP.String())
	if listen == "" {
		return firewallPort{}, nil
	}
	// Go can bind an IPv4 wildcard as a dual-stack socket.
	if listen == "::" && s.cfg.Listen == "0.0.0.0" {
		listen = "0.0.0.0"
	}
	backends := make(map[int]bool, len(s.cfg.Routes))
	for _, r := range s.cfg.Routes {
		target, err := netip.ParseAddrPort(r.Target)
		if err != nil || !target.Addr().IsLoopback() || r.Allow != nil {
			return firewallPort{}, nil
		}
		backends[int(target.Port())] = true
	}
	return firewallPort{Listen: listen, Network: "tcp", Port: addr.Port}, backends
}

func (inst *instance) firewallReady() bool {
	if !inst.req.Enabled || inst.req.Type == "realm" || len(inst.procs) == 0 {
		return false
	}
	for _, p := range inst.procs {
		running, _, restarts, _, started := p.snapshot()
		if !running || (restarts > 0 && time.Since(time.UnixMilli(started)) < startupProbeIn) {
			return false
		}
	}
	return true
}

func (m *Manager) desiredInboundFirewallLocked() []firewallPort {
	mux, backends := m.mux.firewallListener()
	ports := make(map[firewallPort]struct{})
	for _, inst := range m.instances {
		if !inst.firewallReady() {
			continue
		}
		for _, p := range inst.req.Ports {
			if p.Allow != nil || p.InboundID <= 0 || p.Port < 1 || p.Port > 65535 {
				continue
			}
			tcp := p.Network == "tcp" || p.Network == "tcp,udp"
			udp := p.Network == "udp" || p.Network == "tcp,udp"
			if tcp && backends[p.Port] {
				if p.FirewallListen == "" {
					ports[mux] = struct{}{}
				}
				continue
			}
			if p.FirewallListen == "" {
				continue
			}
			listen := publicInboundListen(p.FirewallListen)
			if listen == "" {
				continue
			}
			if tcp {
				ports[firewallPort{Listen: listen, Network: "tcp", Port: p.Port}] = struct{}{}
			}
			if udp {
				ports[firewallPort{Listen: listen, Network: "udp", Port: p.Port}] = struct{}{}
			}
		}
	}
	return slices.SortedFunc(maps.Keys(ports), func(a, b firewallPort) int {
		return cmp.Or(cmp.Compare(a.Listen, b.Listen), cmp.Compare(a.Network, b.Network), cmp.Compare(a.Port, b.Port))
	})
}

func (m *Manager) reconcileInboundFirewall() error {
	var desired []firewallPort
	if m.ctx.Err() == nil {
		desired = m.desiredInboundFirewallLocked()
	}
	err := m.firewallSync(m.baseDir, desired)
	if err == nil {
		m.lastFirewallErr = ""
	} else if err.Error() != m.lastFirewallErr {
		m.lastFirewallErr = err.Error()
		msg := "[flyx] 入站防火墙同步失败，请检查节点防火墙配置和权限: " + err.Error()
		fmt.Println(msg)
		for _, inst := range m.instances {
			inst.logs.add(msg)
		}
	}
	return err
}

func (m *Manager) watchInboundFirewall() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.applyMu.Lock()
			if m.ctx.Err() == nil {
				m.reconcileInboundFirewall()
			}
			m.applyMu.Unlock()
		}
	}
}
