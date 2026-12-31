package kernel

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestTsubasaRelease(t *testing.T) {
	info, ok := Lookup("tsubasa")
	if !ok || info.Name != "Tsubasa" || !info.Implemented || info.Relay || len(info.Versions) != 0 || info.ReleaseRepo != "AFK-in-RL/tsubasa" {
		t.Fatalf("unexpected catalog entry: %+v", info)
	}
	const mirror = "https://mirror.example"
	for _, version := range []string{"314.03", "v314.03"} {
		spec, err := ResolveDownload(info, version, mirror)
		if err != nil {
			t.Fatal(err)
		}
		if spec["url"] != mirror+"/https://github.com/AFK-in-RL/tsubasa/releases/download/v314.03/tsubasa-314.03-linux-{ARCH}.tar.gz" ||
			spec["archive"] != "tar.gz" || spec["binName"] != "tsubasa-server" || spec["checksumUrl"] != nil {
			t.Fatalf("bad release: %v", spec)
		}
		arches := spec["archMap"].(map[string]string)
		sums := spec["sha256"].(map[string]string)
		if len(arches) != 2 || arches["amd64"] != "amd64" || arches["arm64"] != "arm64" ||
			sums["amd64"] != "231b2512a50da41e0e3c6f26368c56453a38921fe8f68f9568b92ade9218e4a0" ||
			sums["arm64"] != "5d8a8c819e7cb91ed290dddc67f0c2467b49c99c3f8c47595374fd7d4e92a57d" {
			t.Fatalf("bad release pins: %v", spec)
		}
	}
	for _, version := range []string{"313.90", "313.91", "314.04", "315.00"} {
		spec, err := ResolveDownload(info, version, mirror+"/")
		base := mirror + "/https://github.com/AFK-in-RL/tsubasa/releases/download/v" + version + "/"
		if err != nil || spec["url"] != base+"tsubasa-"+version+"-linux-{ARCH}.tar.gz" ||
			spec["checksumUrl"] != base+"SHA256SUMS-"+version || spec["sha256"] != nil || spec["github"] != nil {
			t.Errorf("bad download for %s: %v, %v", version, spec, err)
		}
	}
	for _, version := range []string{"", "latest", "313.89", "312.99", "314.3", "314.003", "314.03.1", "314.03-rc1", "vv314.03", "../314.03"} {
		if _, err := ResolveDownload(info, version, ""); err == nil {
			t.Errorf("accepted unresolved or unsupported version %q", version)
		}
	}
}

func TestTsubasaNormalize(t *testing.T) {
	in := Inbound{Protocol: ProtocolTsubasa, Port: 15300, Settings: Settings{TsubasaUpstream: " 127.0.0.1:51820 "}}
	if err := Normalize(TypeTsubasa, &in); err != nil {
		t.Fatal(err)
	}
	s := in.Settings
	if in.NetworkOn(TypeTsubasa) != "udp" || in.Transport.Type != TransportUDP || in.Security.Type != SecurityNone ||
		in.SupportsUsers() || s.TsubasaUpstream != "127.0.0.1:51820" || s.TsubasaFEC == nil || !*s.TsubasaFEC || len(s.Password) < 16 {
		t.Fatal("wrong UDP, auth or FEC defaults")
	}
	if err := Regenerate(TypeTsubasa, &in); err != nil || in.Settings.Password == s.Password || in.Settings.TsubasaUpstream != s.TsubasaUpstream {
		t.Fatalf("regenerate: %v", err)
	}
	other := in
	other.Listen, other.Settings.TsubasaUpstream = "127.0.0.1", "127.0.0.2:15300"
	if err := Normalize(TypeTsubasa, &other); err != nil {
		t.Fatalf("distinct loopback address on same port: %v", err)
	}
	for _, host := range []string{"", ":1", "missing-port", "bad host:1", "udp://host:123", "[name]:80", "-bad:80", "a..b:80",
		"127.0.0.999:1", "0.0.0.0:1", "[::]:1", "::1:1", "host:0", "host:+1", "host:65536", "host:dns",
		"localhost:15300", "LOCALHOST.:15300", "[::ffff:127.0.0.1]:15300", "[::1]:15300", "127.0.0.1:15300", "host:10\n-firewall=true"} {
		bad := in
		bad.Settings.TsubasaUpstream = host
		if err := Normalize(TypeTsubasa, &bad); err == nil {
			t.Errorf("accepted upstream %q", host)
		}
	}
	for _, password := range []string{"too-short", strings.Repeat("p", 129), "a+b-c_d123456789", " abcdefghijklmnop", "abcdefghijklmnop\n"} {
		bad := in
		bad.Settings.Password = password
		if err := Normalize(TypeTsubasa, &bad); err == nil {
			t.Error("accepted invalid PSK")
		}
	}
	for name, change := range map[string]func(*Inbound){
		"same socket": func(i *Inbound) { i.Listen, i.Settings.TsubasaUpstream = "192.0.2.1", "192.0.2.1:15300" },
		"tcp":         func(i *Inbound) { i.Transport.Type = TransportTCP },
		"tls":         func(i *Inbound) { i.Security.Type = SecurityTLS },
		"proxy":       func(i *Inbound) { i.AcceptProxyProtocol = true },
		"users":       func(i *Inbound) { i.Settings.SSSubscriptionUsers = true },
		"egress":      func(i *Inbound) { i.OutboundIPStrategy = OutboundIPv4Only },
		"advanced":    func(i *Inbound) { i.Extra = json.RawMessage(`{"firewall":true}`) },
	} {
		bad := in
		change(&bad)
		if err := Normalize(TypeTsubasa, &bad); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestTsubasaRender(t *testing.T) {
	idle, err := Render(TypeTsubasa, nil)
	if err != nil || !idle.Idle || len(idle.Processes) != 0 {
		t.Fatalf("empty configuration: %+v, %v", idle, err)
	}
	a := Inbound{ID: 1, Protocol: ProtocolTsubasa, Port: 15300, Settings: Settings{TsubasaUpstream: "wg.example:15300"}}
	b := Inbound{ID: 2, Protocol: ProtocolTsubasa, Listen: "192.0.2.1", Port: 15301}
	if err := json.Unmarshal([]byte(`{"tsubasaUpstream":"[2001:db8::1]:51820","tsubasaFec":false,"password":"abc-123_XYZ_4567"}`), &b.Settings); err != nil {
		t.Fatal(err)
	}
	for _, in := range []*Inbound{&a, &b} {
		if err := Normalize(TypeTsubasa, in); err != nil {
			t.Fatal(err)
		}
	}
	render := func(ins ...Inbound) Rendered {
		t.Helper()
		r, err := Render(TypeTsubasa, ins)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := render(b, a)
	if r.Idle || len(r.Processes) != 2 || len(r.Files)+len(r.Args)+len(r.Extras)+len(r.UserMarks) != 0 || r.Hash == "" || r.Hash != render(a, b).Hash {
		t.Fatal("invalid process set or unstable hash")
	}
	for i, want := range [][]string{
		{"-listen", "[::]:15300", "-upstream", "wg.example:15300", "-transport=udp", "-fec=true", "-firewall=false"},
		{"-listen", "192.0.2.1:15301", "-upstream", "[2001:db8::1]:51820", "-transport=udp", "-fec=false", "-firewall=false"},
	} {
		p := r.Processes[i]
		if p.Name != []string{"tsubasa-1", "tsubasa-2"}[i] || !slices.Equal(p.Args, want) || p.Bin != "" ||
			len(p.Env) != 1 || p.Env["TSUBASA_PASSWORD"] != []string{a.Settings.Password, "abc-123_XYZ_4567"}[i] {
			t.Errorf("wrong command or isolated password for process %d", i)
		}
	}
	b.Settings.Password = RandomPassword()
	if render(a, b).Hash == r.Hash {
		t.Fatal("PSK change must restart the server")
	}
	ep := Endpoint{Inbound: a, Host: "192.0.2.2", Port: a.Port}
	_, uri := ShareURI(ep)
	_, clash := ClashProxy(ep)
	_, surge := SurgeLine(ep)
	_, sing := SingboxOutbounds(ep)
	if uri || clash || surge || sing || CheckChain(TypeXray, ep) == nil || CheckChain(TypeSingbox, ep) == nil || CheckChain(TypeTsubasa, ep) == nil {
		t.Fatal("unsupported exports or chains advertised")
	}
	a.Via = &ep
	if _, err := Render(TypeTsubasa, []Inbound{a}); err == nil {
		t.Fatal("accepted chained outbound")
	}
	a.Via, a.Split = nil, []SplitRule{{Action: SplitBlock}}
	if _, err := Render(TypeTsubasa, []Inbound{a}); err == nil {
		t.Fatal("accepted routing rules")
	}
}
