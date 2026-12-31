package kernel

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestTsubasaTunMixed(t *testing.T) {
	tun := Inbound{ID: 21, Protocol: ProtocolTsubasa, Port: 15300}
	if err := json.Unmarshal([]byte(`{"tsubasaMode":"tun","tsubasaTunAddr":"10.9.12.1/24","tsubasaUpstream":"bad","tsubasaFec":false}`), &tun.Settings); err != nil {
		t.Fatal(err)
	}
	udp := Inbound{ID: 22, Protocol: ProtocolTsubasa, Port: 15301, Settings: Settings{TsubasaUpstream: "127.0.0.1:51820"}}
	for _, in := range []*Inbound{&tun, &udp} {
		if err := Normalize(TypeTsubasa, in); err != nil {
			t.Fatal(err)
		}
	}
	if tun.Settings.TsubasaUpstream != "" || tun.Settings.TsubasaFEC == nil || !*tun.Settings.TsubasaFEC || len(tun.Settings.Password) < 16 {
		t.Fatal("expected TUN defaults and a generated password")
	}
	encoded, _ := json.Marshal(udp.Settings)
	if strings.Contains(string(encoded), "tsubasaMode") || strings.Contains(string(encoded), "tsubasaTunAddr") {
		t.Fatal("legacy UDP gained TUN settings")
	}
	r, err := Render(TypeTsubasa, []Inbound{udp, tun})
	if err != nil || len(r.Processes) != 2 {
		t.Fatalf("mixed render failed: %v", err)
	}
	p := r.Processes[0]
	want := []string{"-mode", "server", "-listen", "[::]:15300", "-tun", "flyx0a090c", "-tun-addr", "10.9.12.1/24", "-gateway", "-streams", "-multi", "-fec", "-transport", "udp", "-firewall=false"}
	if p.Bin != "tsubasa-tun" || !slices.Equal(p.Args, want) || len(p.Env) != 1 || p.Env["TSUBASA_PASSWORD"] != tun.Settings.Password ||
		r.Processes[1].Bin != "" || !slices.Contains(r.Processes[1].Args, "-upstream") {
		t.Fatal("expected independent TUN and UDP commands")
	}
	old := tun.Settings.Password
	if err := Regenerate(TypeTsubasa, &tun); err != nil || tun.Settings.Password == old || tun.Settings.TsubasaTunAddr != "10.9.12.1/24" {
		t.Fatal("regeneration must keep the TUN subnet")
	}
	duplicate := tun
	duplicate.ID, duplicate.Port = 23, 15302
	if _, err := Render(TypeTsubasa, []Inbound{tun, duplicate}); err == nil {
		t.Fatal("duplicate TUN subnet was accepted")
	}
}

func TestTsubasaTunRejectUnsafeSettings(t *testing.T) {
	for _, addr := range []string{"", "127.0.0.1/24", "10.9.2.0/24", "10.9.2.2/24", "10.9.2.1/16", "[::1]/24", "::ffff:10.9.2.1/24", "1.1.1.1/24", "10.0.0.1/24,fd09::1/64"} {
		in := Inbound{ID: 1, Protocol: ProtocolTsubasa, Port: 15300}
		if err := json.Unmarshal([]byte(`{"tsubasaMode":"tun","tsubasaTunAddr":"`+addr+`","tsubasaUpstream":"example.org:53"}`), &in.Settings); err != nil {
			t.Fatal(err)
		}
		if err := Normalize(TypeTsubasa, &in); err == nil {
			t.Errorf("accepted %q", addr)
		}
	}
	in := Inbound{ID: 1, Protocol: ProtocolTsubasa, Port: 15300}
	if err := json.Unmarshal([]byte(`{"tsubasaMode":"server","tsubasaUpstream":"example.org:53"}`), &in.Settings); err != nil {
		t.Fatal(err)
	}
	if err := Normalize(TypeTsubasa, &in); err == nil {
		t.Fatal("accepted unknown mode")
	}
}
