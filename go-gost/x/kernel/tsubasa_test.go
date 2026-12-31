package kernel

import (
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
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
		"unverified":           func(r *ApplyRequest) { r.Download.SHA256 = nil },
		"forged pin":           func(r *ApplyRequest) { r.Download.SHA256["amd64"] = strings.Repeat("1", 64) },
		"conflicting checksum": func(r *ApplyRequest) { r.Download.ChecksumURL = r.Download.URL + ".sha256" },
		"reused pins":          func(r *ApplyRequest) { r.Version = "314.04" },
		"empty":                func(r *ApplyRequest) { r.Processes = nil },
		"wrong binary":         func(r *ApplyRequest) { r.Download.BinName = "tsubasa-tun" },
		"wrong architecture":   func(r *ApplyRequest) { r.Download.ArchMap = map[string]string{"arm": "amd64"} },
		"tcp":                  func(r *ApplyRequest) { r.Ports[0].Network = "tcp" },
		"firewall address":     func(r *ApplyRequest) { r.Ports[0].FirewallListen = "192.0.2.1" },
		"hopping":              func(r *ApplyRequest) { r.Ports[0].HopFrom = 5000; r.Ports[0].HopTo = 5500 },
		"firewall":             func(r *ApplyRequest) { r.Processes[0].Args[6] = "-firewall=true" },
		"additional flag":      func(r *ApplyRequest) { r.Processes[0].Args = append(r.Processes[0].Args, "-tun") },
		"extra environment":    func(r *ApplyRequest) { r.Processes[0].Env = map[string]string{"LD_PRELOAD": "bad"} },
		"wrong kernel":         func(r *ApplyRequest) { r.Type = "mieru" },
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

func tsubasaReleaseRequest(base, version string) ApplyRequest {
	req := tsubasaTestRequest()
	req.Version = version
	req.Download.SHA256 = nil
	req.Download.ArchMap["arm64"] = "arm64"
	req.Download.URL = base + "/tsubasa-" + version + "-linux-{ARCH}.tar.gz"
	req.Download.ChecksumURL = base + "/SHA256SUMS-" + version
	return req
}

func TestTsubasaReleaseDownload(t *testing.T) {
	const base = "https://mirror.example/https://github.com/AFK-in-RL/tsubasa/releases/download/v313.90"
	valid := tsubasaReleaseRequest(base, "313.90")
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"latest", "313.89", "314.3", "314.03-beta", "v314.03", "314.03"} {
		req := tsubasaReleaseRequest(base, version)
		if err := req.validate(); err == nil {
			t.Errorf("accepted invalid or unpinned version %s", version)
		}
	}
	for name, mutate := range map[string]func(*Download){
		"unsigned":       func(d *Download) { d.ChecksumURL = "" },
		"invalid URL":    func(d *Download) { d.URL = "%zz" },
		"other manifest": func(d *Download) { d.ChecksumURL = base + "/SHA256SUMS-313.91" },
		"wrong version":  func(d *Download) { d.URL = base + "/tsubasa-313.91-linux-{ARCH}.tar.gz" },
		"wrong arch":     func(d *Download) { d.URL = base + "/tsubasa-313.90-linux-arm64.tar.gz" },
		"supplied hash":  func(d *Download) { d.SHA256 = map[string]string{"amd64": strings.Repeat("0", 64)} },
		"GitHub digest":  func(d *Download) { d.GitHub = &GitHubRelease{Repo: "other/project"} },
	} {
		req := tsubasaReleaseRequest(base, "313.90")
		mutate(req.Download)
		if err := req.validate(); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestTsubasaSignedManifest(t *testing.T) {
	// Unmodified SHA256SUMS-313.91 and .sig from AFK-in-RL/tsubasa v313.91.
	const sums = `6e8ff5e32c46f08502efc91c7e8ce6c3b1e7076cdebde112907fc2ab533b77ba *tsubasa-313.91-darwin-arm64.tar.gz
f2358685abd6439ab01d6501dd8535eb9ef8652ab7c9feb0b56a233e0b41d4c5 *tsubasa-313.91-freebsd-amd64.tar.gz
a1be8869172abce878b050db0deec72974d76b1f7e7fac312349935d31ca3242 *tsubasa-313.91-freebsd-arm64.tar.gz
b1f465b603c92ea756dddde5a41184ad6c17b4b33b52a8e2ca921f5c187d1837 *tsubasa-313.91-linux-amd64.tar.gz
f631b69a838027f303043095580a91d069cef3976fa6457e15a643be66fc9673 *tsubasa-313.91-linux-arm64.tar.gz
98f1dcc93ddcf5e0fcbc95da3dd2f8dd9d2cef19edd888cd7b734dac05745275 *tsubasa-313.91-windows-amd64.zip
`
	const sig = "MQncyaXTr6JsYcldandChrhzgAgSXwrmVUMOPmxE3lEQT4tek1QdOUvhOcgbZyQ4tI0pgXQG0S22djNIL1NdAQ==\n"
	want := map[string]string{
		"amd64": "b1f465b603c92ea756dddde5a41184ad6c17b4b33b52a8e2ca921f5c187d1837",
		"arm64": "f631b69a838027f303043095580a91d069cef3976fa6457e15a643be66fc9673",
	}[runtime.GOARCH]
	if want == "" {
		t.Skip("only amd64 and arm64 have a release archive")
	}
	for _, tc := range []struct{ name, version, manifest, signature, wantErr string }{
		{"bad archive", "313.91", sums, sig, want},
		{"wrong release", "313.90", sums, sig, "tsubasa-313.90-linux-"},
		{"tampered manifest", "313.91", sums + "\n", sig, "签名无效"},
		{"wrong signature", "313.91", sums, "A" + sig[1:], "签名无效"},
		{"oversized signature", "313.91", sums, sig + strings.Repeat(" ", 1024), "文件过大"},
		{"oversized manifest", "313.91", sums + strings.Repeat(" ", 64<<10), sig, "文件过大"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/SHA256SUMS-" + tc.version:
					_, _ = w.Write([]byte(tc.manifest))
				case "/SHA256SUMS-" + tc.version + ".sig":
					_, _ = w.Write([]byte(tc.signature))
				case "/tsubasa-" + tc.version + "-linux-" + runtime.GOARCH + ".tar.gz":
					_, _ = w.Write([]byte("wrong archive"))
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			m := NewManager(t.TempDir())
			req := tsubasaReleaseRequest(srv.URL, tc.version)
			if _, err := m.Apply(req); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %q: %v", tc.wantErr, err)
			}
			if _, err := os.Stat(m.binDir(req.Type, req.Version)); !os.IsNotExist(err) {
				t.Fatal("unverified binary directory left behind")
			}
		})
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
