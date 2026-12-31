package kernel

import (
	"slices"
	"strings"
	"testing"
)

func tsubasaTestRequest() ApplyRequest {
	return ApplyRequest{
		Type: "tsubasa", Version: "314.03", Enabled: true,
		Download: &Download{
			Archive: "tar.gz", BinName: "tsubasa-server",
			URL:     "https://github.com/AFK-in-RL/tsubasa/releases/download/v314.03/tsubasa-314.03-linux-{ARCH}.tar.gz",
			ArchMap: map[string]string{"amd64": "amd64"},
			SHA256:  map[string]string{"amd64": "231b2512a50da41e0e3c6f26368c56453a38921fe8f68f9568b92ade9218e4a0"},
		},
		Processes: []ProcessSpec{{
			Name: "tsubasa-1",
			Args: []string{"-listen", "[::]:15300", "-upstream", "127.0.0.1:51820", "-transport=udp", "-fec=true", "-firewall=false"},
			Env:  map[string]string{"TSUBASA_PASSWORD": "test-PSK_1234567"},
		}},
		Ports: []Port{{InboundID: 1, Network: "udp", Port: 15300}},
	}
}

func TestTsubasaAdapter(t *testing.T) {
	req := tsubasaTestRequest()
	if err := req.validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(adapters[req.Type].versionArgs, []string{"-version"}) ||
		!slices.Equal(expandEnv(req.Processes[0].Env, "", ""), []string{"TSUBASA_PASSWORD=test-PSK_1234567"}) {
		t.Fatal("incorrect Tsubasa version command or PSK environment")
	}
	for name, mutate := range map[string]func(*ApplyRequest){
		"unverified":         func(r *ApplyRequest) { r.Download.SHA256 = nil },
		"empty":              func(r *ApplyRequest) { r.Processes = nil },
		"wrong binary":       func(r *ApplyRequest) { r.Download.BinName = "tsubasa-tun" },
		"wrong architecture": func(r *ApplyRequest) { r.Download.ArchMap = map[string]string{"arm": "amd64"} },
		"tcp":                func(r *ApplyRequest) { r.Ports[0].Network = "tcp" },
		"hopping":            func(r *ApplyRequest) { r.Ports[0].HopFrom = 5000; r.Ports[0].HopTo = 5500 },
		"firewall":           func(r *ApplyRequest) { r.Processes[0].Args[6] = "-firewall=true" },
		"additional flag":    func(r *ApplyRequest) { r.Processes[0].Args = append(r.Processes[0].Args, "-tun") },
		"extra environment":  func(r *ApplyRequest) { r.Processes[0].Env = map[string]string{"LD_PRELOAD": "bad"} },
		"wrong kernel":       func(r *ApplyRequest) { r.Type = "mieru" },
		"invalid PSK": func(r *ApplyRequest) {
			r.Processes[0].Env = map[string]string{"TSUBASA_PASSWORD": strings.Repeat("b", 15)}
		},
	} {
		bad := tsubasaTestRequest()
		mutate(&bad)
		if err := bad.validate(); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestTsubasaIdleRestart(t *testing.T) {
	req := tsubasaTestRequest()
	req.Processes, req.Ports, req.Enabled = nil, nil, false
	if err := req.validate(); err != nil {
		t.Fatal(err)
	}
	m := NewManager(t.TempDir())
	m.instances[req.Type] = &instance{req: req}
	state, err := m.Control(req.Type, "restart")
	if err != nil || state.Enabled || state.Running {
		t.Fatalf("restart must leave an empty kernel idle: %+v %v", state, err)
	}
}
