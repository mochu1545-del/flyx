package kernel

import (
	"errors"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type inboundRules struct {
	history [][]firewallPort
	err     error
}

func (r *inboundRules) manager(t *testing.T, dir string) *Manager {
	t.Helper()
	m := NewManager(dir)
	m.firewallSync = func(baseDir string, desired []firewallPort) error {
		if baseDir != dir {
			t.Errorf("rules written under %q instead of %q", baseDir, dir)
		}
		r.history = append(r.history, desired)
		return r.err
	}
	t.Cleanup(m.Shutdown)
	return m
}

func (r *inboundRules) want(t *testing.T, ports ...firewallPort) {
	t.Helper()
	if len(r.history) == 0 || !slices.Equal(r.history[len(r.history)-1], ports) {
		t.Fatalf("wanted %v, rule history %v", ports, r.history)
	}
}

func runningInboundKernel(m *Manager, name string, ports ...Port) *instance {
	logs := &logRing{}
	p := newProcess("", nil, "", logs)
	p.running = true
	close(p.done)
	inst := &instance{
		req:   ApplyRequest{Type: name, Enabled: true, Ports: ports},
		logs:  logs,
		procs: []*process{p},
	}
	m.instances[name] = inst
	return inst
}

func TestInboundFirewallUnion(t *testing.T) {
	stubNft(t)
	var rules inboundRules
	m := rules.manager(t, t.TempDir())
	shared := Port{InboundID: 1, Network: "tcp,udp", Port: 443, FirewallListen: "::"}
	ports := []Port{
		shared, shared,
		{InboundID: 2, Network: "tcp", Port: 8443, FirewallListen: "::ffff:192.0.2.9"},
		{InboundID: 3, Network: "tcp", Port: 8443, FirewallListen: "2001:db8::9"},
		{InboundID: 4, Network: "tcp", Port: 9000, FirewallListen: "::", Allow: []string{}},
		{InboundID: 5, Network: "tcp", Port: 9001, FirewallListen: "::", Allow: []string{"192.0.2.0/24"}},
		{InboundID: 6, Network: "tcp,all", Port: 9002, FirewallListen: "::"},
		{InboundID: 7, Network: "udp", Port: 65536, FirewallListen: "::"},
	}
	for i, addr := range []string{"", "127.0.0.1", "::1", "::ffff:127.0.0.1", "10.1.1.1", "192.168.1.2",
		"172.16.0.1", "100.64.0.1", "100.127.255.255", "169.254.1.2", "0.0.0.1", "240.1.1.1",
		"224.0.1.1", "fc00::1", "fe80::2", "2001:db8::1%eth0", "example.org", "0.0.0.0/0"} {
		ports = append(ports, Port{InboundID: int64(10 + i), Network: "udp", Port: 12345, FirewallListen: addr})
	}
	runningInboundKernel(m, "xray", ports...)
	runningInboundKernel(m, "singbox", Port{InboundID: 30, Network: "tcp", Port: 443, FirewallListen: "::"})
	runningInboundKernel(m, "tsubasa", Port{InboundID: 31, Network: "udp", Port: 15300, FirewallListen: "0.0.0.0"})
	blocked := Port{InboundID: 32, Network: "udp", Port: 20000, FirewallListen: "::"}
	runningInboundKernel(m, "realm", blocked)
	runningInboundKernel(m, "mieru", blocked).req.Enabled = false
	runningInboundKernel(m, "snell", blocked).procs[0].running = false
	m.restore()
	tcp := firewallPort{"::", "tcp", 443}
	udp := firewallPort{"0.0.0.0", "udp", 15300}
	rules.want(t, udp, firewallPort{"192.0.2.9", "tcp", 8443}, firewallPort{"2001:db8::9", "tcp", 8443}, tcp, firewallPort{"::", "udp", 443})
	if _, err := m.Control("xray", "stop"); err != nil {
		t.Fatal(err)
	}
	rules.want(t, udp, tcp)
	if _, err := m.Control("singbox", "remove"); err != nil {
		t.Fatal(err)
	}
	rules.want(t, udp)
	m.Shutdown()
	rules.want(t)
}

type inboundMuxListener struct {
	net.Listener
	addr *net.TCPAddr
}

func (l inboundMuxListener) Addr() net.Addr { return l.addr }
func (l inboundMuxListener) Close() error   { return nil }

func TestInboundFirewallMux(t *testing.T) {
	stubNft(t)
	var rules inboundRules
	m := rules.manager(t, t.TempDir())
	runningInboundKernel(m, "xray", Port{InboundID: 1, Network: "tcp", Port: 12345})
	runningInboundKernel(m, "singbox", Port{InboundID: 2, Network: "tcp", Port: 12346})
	cfg := MuxConfig{
		Enabled: true, Listen: "::", Port: 443, AutoFirewall: true,
		Routes: []MuxRoute{
			{SNI: "one.example", Target: "127.0.0.1:12345"},
			{SNI: "two.example", Target: "127.0.0.1:12346"},
		},
	}
	m.mux.cfg = cfg
	m.mux.running = true
	m.mux.ln = inboundMuxListener{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 443}}
	apply := func(c MuxConfig, want ...firewallPort) {
		t.Helper()
		if _, err := m.ApplyMux(c); err != nil {
			t.Fatal(err)
		}
		rules.want(t, want...)
	}
	public := firewallPort{"0.0.0.0", "tcp", 443}
	apply(cfg, public)
	cfg.AutoFirewall = false
	apply(cfg)
	cfg.AutoFirewall = true
	cfg.Routes[0].Allow = []string{}
	apply(cfg)
	cfg.Routes[0].Allow = nil
	cfg.FallbackTarget = "127.0.0.1:12345"
	apply(cfg)
	cfg.FallbackTarget = ""
	cfg.Routes[0].Target = "192.0.2.1:12345"
	apply(cfg)
	cfg.Routes[0].Target = "127.0.0.1:12345"
	apply(cfg, public)
	if _, err := m.Control("xray", "stop"); err != nil {
		t.Fatal(err)
	}
	rules.want(t, public)
	if _, err := m.Control("singbox", "stop"); err != nil {
		t.Fatal(err)
	}
	rules.want(t)
	runningInboundKernel(m, "singbox", Port{InboundID: 2, Network: "udp", Port: 12346})
	apply(cfg)
	runningInboundKernel(m, "xray", Port{InboundID: 1, Network: "tcp", Port: 12345})
	apply(cfg, public)
	apply(MuxConfig{})
}

func TestInboundFirewallRepairAndCancellation(t *testing.T) {
	stubNft(t)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		m := NewManager(dir)
		updates := make(chan []firewallPort, 8)
		m.firewallSync = func(_ string, desired []firewallPort) error {
			updates <- desired
			return nil
		}
		want := func(ports ...firewallPort) {
			t.Helper()
			synctest.Wait()
			select {
			case got := <-updates:
				if !slices.Equal(got, ports) {
					t.Fatalf("wanted %v, got %v", ports, got)
				}
			default:
				t.Fatalf("no firewall update for %v", ports)
			}
		}
		inst := runningInboundKernel(m, "xray", Port{InboundID: 1, Network: "tcp", Port: 443, FirewallListen: "::"})
		p := inst.procs[0]
		p.running = false
		m.Restore()
		want()
		tick := func(running bool) {
			p.mu.Lock()
			p.running = running
			p.mu.Unlock()
			time.Sleep(time.Minute)
		}
		endpoint := firewallPort{"::", "tcp", 443}
		tick(true)
		want(endpoint)
		tick(true)
		want(endpoint)
		tick(false)
		want()
		time.Sleep(time.Minute - time.Second)
		p.mu.Lock()
		p.restarts = 1
		p.running = true
		p.startedAt = time.Now().UnixMilli()
		p.mu.Unlock()
		time.Sleep(time.Second)
		want()
		tick(true)
		want(endpoint)
		m.Shutdown()
		want()
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, err := m.Control("xray", "start"); err == nil || len(updates) != 0 {
			t.Fatal("shutdown allowed another start or firewall update")
		}
	})
}

func TestInboundFirewallDoesNotBlockStatus(t *testing.T) {
	stubNft(t)
	m := NewManager(t.TempDir())
	runningInboundKernel(m, "xray", Port{InboundID: 1, Network: "tcp", Port: 443, FirewallListen: "::"})
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	m.firewallSync = func(_ string, desired []firewallPort) error {
		if len(desired) > 0 {
			close(started)
			<-release
		}
		return nil
	}
	go func() {
		m.restore()
		close(done)
	}()
	defer func() {
		close(release)
		<-done
		m.Shutdown()
	}()
	select {
	case <-started:
	case <-done:
		t.Fatal("missing firewall update")
	}
	status := make(chan Status, 1)
	go func() { status <- m.Status("xray") }()
	select {
	case st := <-status:
		if len(st.Kernels) != 1 || !st.Kernels[0].Running {
			t.Fatalf("missing running kernel: %+v", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("firewall command blocked status")
	}
}

func TestInboundFirewallFailure(t *testing.T) {
	stubNft(t)
	rules := inboundRules{err: errors.New("permission denied")}
	m := rules.manager(t, t.TempDir())
	runningInboundKernel(m, "xray", Port{InboundID: 1, Network: "tcp", Port: 443, FirewallListen: "::"})
	for range 2 {
		if _, err := m.ApplyMux(MuxConfig{}); err != nil {
			t.Fatal(err)
		}
	}
	st := m.Status("xray").Kernels[0]
	if !st.Running || st.Error != "" || strings.Count(strings.Join(st.Logs, "\n"), "permission denied") != 1 {
		t.Fatalf("firewall failure stopped service, hid the warning or spammed logs: %+v", st)
	}
	if err := m.Uninstall(); !errors.Is(err, rules.err) {
		t.Fatalf("uninstall lost cleanup failure: %v", err)
	}
	rules.want(t)
}

func TestInboundFirewallKernelLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as fake kernel")
	}
	stubNft(t)
	srv, _ := serveKernel(t, zipWith(t, map[string]string{"xray": fakeKernel}))
	dir := t.TempDir()
	var rules inboundRules
	m := rules.manager(t, dir)
	req := applyRequest(srv, "good", true)
	tcp := firewallPort{"::", "tcp", 443}
	first, err := m.Apply(req)
	if err != nil || !first.Running {
		t.Fatalf("first start: %+v %v", first, err)
	}
	rules.want(t)
	rules.history = nil
	req.Ports[0].FirewallListen = "::"
	req.ProcessHash = req.Hash
	req.Hash = hashString("firewall on")
	if st, err := m.Apply(req); err != nil || !st.Running || st.Pid != first.Pid || st.ConfigHash != req.Hash {
		t.Fatalf("metadata update restarted kernel: %+v %v", st, err)
	}
	rules.want(t, tcp)
	bad := applyRequest(srv, "crash", true)
	bad.Ports[0].FirewallListen = "::"
	bad.Ports[0].Port = 444
	if st, err := m.Apply(bad); err == nil || !st.Running || st.ConfigHash != req.Hash {
		t.Fatalf("rollback: %+v %v", st, err)
	}
	for _, ruleset := range rules.history {
		if !slices.Equal(ruleset, []firewallPort{tcp}) {
			t.Fatalf("failed configuration changed access: %v", rules.history)
		}
	}
	m.Shutdown()
	rules.want(t)
	m = rules.manager(t, dir)
	m.restore()
	rules.want(t, tcp)
	for _, action := range []string{"stop", "start", "restart", "remove"} {
		rules.history = nil
		if _, err := m.Control("xray", action); err != nil {
			t.Fatal(err)
		}
		if action == "start" || action == "restart" {
			rules.want(t, tcp)
		} else {
			rules.want(t)
		}
	}
	if st, err := m.Apply(bad); err == nil || st.Running {
		t.Fatalf("invalid first configuration: %+v %v", st, err)
	}
	rules.want(t)
}
