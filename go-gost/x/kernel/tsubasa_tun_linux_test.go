package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTsubasaTunGatewayLifecycle(t *testing.T) {
	stubNft(t)
	var conflict atomic.Bool
	old := inspectTunHost
	inspectTunHost = func() (tunHost, error) {
		return tunHost{devices: map[string]bool{"flyx0a090c": conflict.Load()}}, nil
	}
	t.Cleanup(func() { inspectTunHost = old })
	m := NewManager(t.TempDir())
	defer m.Shutdown()
	req := tsubasaTunRequest()
	second := req.Processes[1]
	second.Name = "tsubasa-3"
	second.Args = append([]string(nil), second.Args...)
	second.Args[3], second.Args[5], second.Args[7] = "0.0.0.0:15302", "flyx0a090d", "10.9.13.1/24"
	req.Processes[0], req.Processes[1] = req.Processes[1], second
	req.Ports[0], req.Ports[1] = req.Ports[1], Port{InboundID: 3, Port: 15302, Network: "udp"}
	dir := m.binDir(req.Type, req.Version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const gateway = `#!/bin/sh
trap 'echo "$6" >> stopped; exit 0' TERM
echo 'netcfg: gateway on — NAT'
if [ "$6" = flyx0a090c ]; then
  while [ ! -e release ]; do sleep 0.05; done
else
  touch second
fi
echo 'tsubasa-tun server [udp]: online | gateway=true multi=true'
while :; do sleep 0.05; done
`
	for bin, script := range map[string]string{"tsubasa-server": "#!/bin/sh\necho 314.03\n", "tsubasa-tun": gateway} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	run := m.runDir(req.Type)
	if st, err := m.Apply(req); err == nil || st.Running {
		t.Fatal("NAT without a bound UDP socket was reported as ready")
	}
	if _, err := os.Stat(filepath.Join(run, "second")); !os.IsNotExist(err) {
		t.Fatal("the next gateway started before the first was ready")
	}
	if err := os.WriteFile(filepath.Join(run, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !m.state(req.Type, false).Running {
		if time.Now().After(deadline) {
			t.Fatalf("gateways did not start: %v", m.state(req.Type, true).Logs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	bin := filepath.Join(dir, "tsubasa-tun")
	if err := os.Chmod(bin, 0o600); err != nil {
		t.Fatal(err)
	}
	req.Enabled = false
	if st, err := m.Apply(req); err != nil || st.Running {
		t.Fatalf("disabling a running gateway required an executable: %v", err)
	}
	stopped, err := os.ReadFile(filepath.Join(run, "stopped"))
	if err != nil || strings.TrimSpace(string(stopped)) != "flyx0a090d\nflyx0a090c" {
		t.Fatalf("wrong gateway shutdown order: %q, %v", stopped, err)
	}
	if st, err := m.Control(req.Type, "start"); err == nil || st.Running || st.Enabled {
		t.Fatalf("start did not reject the missing executable: %v", err)
	}
	if err := os.Chmod(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	conflict.Store(true)
	if st, err := m.Control(req.Type, "restart"); err == nil || st.Running || !strings.Contains(err.Error(), "flyx0a090c") {
		t.Fatalf("restart did not report the device conflict: %v", err)
	}
}
