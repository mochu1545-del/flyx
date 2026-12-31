package kernel

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tsubasaTunRequest() ApplyRequest {
	r := tsubasaTestRequest()
	r.Processes = append(r.Processes, ProcessSpec{
		Name: "tsubasa-2", Bin: "tsubasa-tun",
		Args: []string{"-mode", "server", "-listen", "0.0.0.0:15301", "-tun", "flyx0a090c", "-tun-addr", "10.9.12.1/24", "-gateway", "-streams", "-multi", "-fec", "-transport", "udp", "-firewall=false"},
		Env:  map[string]string{"TSUBASA_PASSWORD": "independent-TUN-password"},
	})
	r.Ports = append(r.Ports, Port{InboundID: 2, Port: 15301, Network: "udp"})
	return r
}

func TestTsubasaTunAdapter(t *testing.T) {
	req := tsubasaTunRequest()
	if err := req.validate(); err != nil {
		t.Fatalf("mixed configuration: %v", err)
	}
	for name, change := range map[string]func(*ApplyRequest){
		"path":                   func(r *ApplyRequest) { r.Processes[1].Bin = "../tsubasa-tun" },
		"wrong binary":           func(r *ApplyRequest) { r.Processes[1].Bin = "" },
		"extra args":             func(r *ApplyRequest) { r.Processes[1].Args = append(r.Processes[1].Args, "-config", "other") },
		"device":                 func(r *ApplyRequest) { r.Processes[1].Args[5] = "eth0" },
		"public address":         func(r *ApplyRequest) { r.Processes[1].Args[5] = "flyxc00002"; r.Processes[1].Args[7] = "192.0.2.1/24" },
		"wrong cidr":             func(r *ApplyRequest) { r.Processes[1].Args[7] = "10.9.12.1/8" },
		"wrong server":           func(r *ApplyRequest) { r.Processes[1].Args[7] = "10.9.12.2/24" },
		"wrong mode":             func(r *ApplyRequest) { r.Processes[1].Args[1] = "client" },
		"port range":             func(r *ApplyRequest) { r.Processes[1].Args[3] = "0.0.0.0:15301-15320" },
		"wrong port":             func(r *ApplyRequest) { r.Processes[1].Args[3] = "0.0.0.0:9999" },
		"fake tcp":               func(r *ApplyRequest) { r.Processes[1].Args[13] = "tcp" },
		"FEC":                    func(r *ApplyRequest) { r.Processes[1].Args[11] = "-fec=false" },
		"firewall":               func(r *ApplyRequest) { r.Processes[1].Args[14] = "-firewall=true" },
		"PATH":                   func(r *ApplyRequest) { r.Processes[1].Env["PATH"] = "/tmp" },
		"no PSK":                 func(r *ApplyRequest) { r.Processes[1].Env = nil },
		"supplementary binaries": func(r *ApplyRequest) { r.Extras = []ExtraBinary{{Name: "tsubasa-tun", Download: r.Download}} },
		"config":                 func(r *ApplyRequest) { r.Files = []File{{Name: "malicious"}} },
		"UDP listen":             func(r *ApplyRequest) { r.Processes[0].Args[1] = "-server" },
		"UDP upstream":           func(r *ApplyRequest) { r.Processes[0].Args[3] = "-config=bad" },
		"duplicate subnet": func(r *ApplyRequest) {
			duplicate := r.Processes[1]
			duplicate.Name = "tsubasa-3"
			duplicate.Args = append([]string(nil), duplicate.Args...)
			duplicate.Args[3] = "0.0.0.0:15302"
			r.Ports = append(r.Ports, Port{InboundID: 3, Port: 15302, Network: "udp"})
			r.Processes = append(r.Processes, duplicate)
		},
	} {
		r := tsubasaTunRequest()
		change(&r)
		if err := r.validate(); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestTsubasaTunRequiresPatchedServer(t *testing.T) {
	req := tsubasaReleaseRequest("https://mirror.example/v313.91", "313.91")
	if err := req.validate(); err != nil {
		t.Fatalf("legacy UDP rollback: %v", err)
	}
	mixed := tsubasaTunRequest()
	req.Processes, req.Ports = mixed.Processes, mixed.Ports
	if err := req.validate(); err == nil || !strings.Contains(err.Error(), "314.03") {
		t.Fatalf("TUN on an older server: %v", err)
	}
}

func TestTsubasaTunAllocation(t *testing.T) {
	host := tunHost{devices: map[string]bool{}}
	first, err := host.pick(nil)
	if err != nil || !first.Addr().IsPrivate() || !first.Addr().Is4() || first.Bits() != 24 || first.Addr().As4()[3] != 1 {
		t.Fatalf("unsafe automatic address %s: %v", first, err)
	}
	second, err := host.pick([]string{first.String()})
	if err != nil || first.Overlaps(second) {
		t.Fatalf("reused panel reservation: %v", err)
	}
	host.devices[tunName(first)] = true
	host.routes = []netip.Prefix{netip.PrefixFrom(second.Addr().Next(), 32)}
	third, err := host.pick(nil)
	if err != nil || third.Overlaps(first) || third.Overlaps(second) {
		t.Fatalf("host conflict: %v", err)
	}
	host.routes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	if _, err := host.pick(nil); err == nil {
		t.Fatal("reused an existing route")
	}
}

func TestTsubasaTunMissingFromArchive(t *testing.T) {
	req := tsubasaTunRequest()
	m := NewManager(t.TempDir())
	defer m.Shutdown()
	dir := m.binDir(req.Type, req.Version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, req.Download.BinName), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := stubNft(t)
	state, err := m.Apply(req)
	if err == nil || !strings.Contains(err.Error(), "tsubasa-tun") || state.Running || len(rec.scripts) != 0 {
		t.Fatalf("incomplete archive must fail before starting UDP or applying rules: %v", err)
	}
}

func TestTsubasaTunReapply(t *testing.T) {
	r := tsubasaTunRequest()
	p := netip.MustParsePrefix("10.9.12.1/24")
	host := tunHost{routes: []netip.Prefix{p.Masked()}, devices: map[string]bool{"flyx0a090c": true}}
	active := &process{tun: &tunGateway{addr: p}, running: true}
	if err := host.checkApply(r.Processes, []*process{active}); err != nil {
		t.Fatalf("a running gateway rejected its own link: %v", err)
	}
	active.running = false
	if err := host.checkApply(r.Processes, []*process{active}); err == nil {
		t.Fatal("a stopped gateway was allowed to take over a foreign link")
	}
	if err := host.check(p); err == nil {
		t.Fatal("supervisor retry should refuse a conflicting link")
	}
}

func TestTsubasaTunChildIsolation(t *testing.T) {
	t.Setenv("FLYX_TEST_PARENT", "private")
	spec := tsubasaTunRequest().Processes[1]
	p := newProcess("tsubasa-tun", spec.Args, t.TempDir(), &logRing{})
	p.env = expandEnv(spec.Env, "", "")
	p.configureTsubasa(spec)
	if len(p.env) != 2 || p.env[0] != "TSUBASA_PASSWORD=independent-TUN-password" || p.env[1] != "PATH=/usr/sbin:/usr/bin:/sbin:/bin" {
		t.Fatal("TUN child must only receive its own password and system tools path")
	}
	if !p.onLine("unexpected independent-TUN-password") || !p.onLine("tsubasa://another-secret@example.net") || p.onLine("gateway up") {
		t.Fatal("sensitive output would reach kernel logs or safe output would be lost")
	}
}
