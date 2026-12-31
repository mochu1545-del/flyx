package kernel

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTsubasaNftLifecycle(t *testing.T) {
	rec := stubNft(t)
	m := NewManager(t.TempDir())
	m.instances["xray"] = &instance{logs: &logRing{}, req: ApplyRequest{
		Type: "xray", Enabled: true, Ports: []Port{{InboundID: 1, Network: "tcp", Port: 443}},
	}}
	syncRules := func() string {
		t.Helper()
		if err := m.syncNft(); err != nil {
			t.Fatal(err)
		}
		return rec.scripts[len(rec.scripts)-1]
	}
	xray := syncRules()
	if strings.Contains(xray, "icmp") {
		t.Fatal("unrelated kernel installed the ICMP filter")
	}
	ts := &instance{logs: &logRing{}, req: ApplyRequest{Type: "tsubasa", Enabled: true}}
	m.instances["tsubasa"] = ts
	if syncRules() != xray {
		t.Fatal("empty Tsubasa changed the rules")
	}
	ts.req.Enabled = false
	ts.req.Ports = []Port{
		{InboundID: 2, Network: "udp", Port: 15300},
		{InboundID: 3, Network: "udp", Port: 15301},
	}
	disabled := syncRules()
	if strings.Contains(disabled, "drop") || !strings.Contains(disabled, "udp dport 15300 counter") {
		t.Fatalf("disabled inbounds should only count traffic:\n%s", disabled)
	}
	ts.req.Enabled = true
	enabled := syncRules()
	const rule = "\t\tmeta nfproto ipv4 iifname != \"lo\" icmp type destination-unreachable @th,160,32 0x7f000006 drop\n"
	input, _, _ := strings.Cut(enabled, "chain output")
	if !strings.Contains(input, "hook input priority -150; policy accept;\n"+rule) ||
		strings.Replace(enabled, rule, "", 1) != disabled {
		t.Fatalf("expected only one targeted ICMP filter in input:\n%s", enabled)
	}
	n := len(rec.scripts)
	if syncRules() != enabled || len(rec.scripts) != n {
		t.Fatal("unchanged Tsubasa reset counters")
	}
	if _, err := m.Control("tsubasa", "stop"); err != nil || rec.scripts[len(rec.scripts)-1] != disabled {
		t.Fatalf("stop did not remove just the ICMP rule: %v", err)
	}
	ts.req.Enabled = true
	if syncRules() != enabled {
		t.Fatal("re-enabling did not restore the filter")
	}
	if _, err := m.Control("tsubasa", "remove"); err != nil || rec.scripts[len(rec.scripts)-1] != xray {
		t.Fatalf("removal did not leave other kernels intact: %v", err)
	}
}

func TestTsubasaNftRestore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as fake kernel")
	}
	rec := stubNft(t)
	dir := t.TempDir()
	m := NewManager(dir)
	t.Setenv("FLYX_TEST_PARENT", "private")
	const fake = `#!/bin/sh
if [ "$1" = -version ]; then echo test; exit 0; fi
[ -z "$FLYX_TEST_PARENT" ] && [ -n "$TSUBASA_PASSWORD" ] || exit 1
exec sleep 300
`
	req := tsubasaTestRequest()
	req.Download.URL = ""
	req.Download.SHA256["amd64"] = sha([]byte(fake))
	binDir := m.binDir(req.Type, req.Version)
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, req.Download.BinName), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	if st, err := m.Apply(req); err != nil || !st.Running || len(rec.scripts) != 1 || !strings.Contains(rec.scripts[0], "@th,160,32") {
		m.Shutdown()
		t.Fatalf("initial apply: %+v %v %v", st, err, rec.scripts)
	}
	m.Shutdown()
	enabled := rec.scripts[0]
	rec = stubNft(t)
	m = NewManager(dir)
	defer m.Shutdown()
	m.restore()
	if !m.state(req.Type, false).Running || len(rec.scripts) != 1 || rec.scripts[0] != enabled {
		t.Fatalf("restore lost the ICMP rule: %v", rec.scripts)
	}
	req.Enabled = false
	if st, err := m.Apply(req); err != nil || st.Running || strings.Contains(rec.scripts[len(rec.scripts)-1], "icmp") {
		t.Fatalf("disable kept the ICMP rule: %+v %v %v", st, err, rec.scripts)
	}
	if st, err := m.Control(req.Type, "start"); err != nil || !st.Running || rec.scripts[len(rec.scripts)-1] != enabled {
		t.Fatalf("start lost the ICMP rule: %+v %v %v", st, err, rec.scripts)
	}
	if _, err := m.Control(req.Type, "remove"); err != nil || strings.Contains(rec.scripts[len(rec.scripts)-1], "chain input") {
		t.Fatalf("last removal left a host filter: %v %v", err, rec.scripts)
	}
}

func TestTsubasaNftUnavailable(t *testing.T) {
	for _, failure := range []error{errNftDenied, errors.New("nft missing")} {
		t.Run(failure.Error(), func(t *testing.T) {
			rec := stubNft(t)
			available := nftAvailable
			nftAvailable = func() error { return failure }
			m := NewManager(t.TempDir())
			if err := m.syncNft(); err != nil {
				t.Fatal(err)
			}
			ts := &instance{logs: &logRing{}, req: ApplyRequest{
				Type: "tsubasa", Enabled: true, Ports: []Port{{InboundID: 1, Network: "udp", Port: 15300}},
			}}
			m.instances["tsubasa"] = ts
			for range 2 {
				if err := m.syncNft(); err != nil {
					t.Fatalf("optional mitigation blocked the kernel: %v", err)
				}
			}
			st := m.Status("tsubasa")
			if st.NftAvailable || st.NftError != nftUnavailableText(failure) ||
				strings.Count(strings.Join(st.Kernels[0].Logs, "\n"), "CVE-2026-157840") != 1 {
				t.Fatalf("missing status or duplicate mitigation warning: %+v", st)
			}
			ts.req.Ports[0].Allow = []string{"192.0.2.0/24"}
			if err := m.syncNft(); err == nil || !strings.Contains(m.state("tsubasa", false).Error, "白名单") {
				t.Fatal("whitelist failure must still block startup")
			}
			nftAvailable = available
			if err := m.syncNft(); err != nil || len(rec.scripts) != 1 ||
				!strings.Contains(rec.scripts[0], "@th,160,32") || !strings.Contains(rec.scripts[0], "@allow4_1 drop") {
				t.Fatalf("recovery did not install both filters: %v %v", err, rec.scripts)
			}
		})
	}
}
