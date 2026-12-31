package kernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeFirewall struct {
	ipt    map[string][]string
	nft    string
	writes []string
	fail   bool
}

func (f *fakeFirewall) run(ctx context.Context, tool, stdin string, args ...string) (string, error) {
	if _, ok := ctx.Deadline(); !ok {
		return "", errors.New("unbounded firewall invocation")
	}
	if tool == "nft" {
		if f.nft == "" {
			return "", exec.ErrNotFound
		}
		if stdin == "" {
			return f.nft, nil
		}
		f.writes = append(f.writes, stdin)
		return "", nil
	}
	lines, ok := f.ipt[tool]
	if !ok {
		return "", exec.ErrNotFound
	}
	if args[2] == "-S" {
		return strings.Join(lines, "\n"), nil
	}
	if f.fail {
		return "", errors.New("permission denied")
	}
	f.writes = append(f.writes, tool+" "+strings.Join(args[2:], " "))
	spec := "-A " + strings.Join(args[3:], " ")
	switch args[2] {
	case "-D":
		i := slices.Index(lines, spec)
		if i < 0 {
			return "", fmt.Errorf("rule absent: %s", spec)
		}
		f.ipt[tool] = slices.Delete(lines, i, i+1)
	case "-A":
		f.ipt[tool] = append(lines, spec)
	default:
		return "", fmt.Errorf("unexpected command: %v", args)
	}
	return "", nil
}

func TestFirewallSharedRulesAndRestart(t *testing.T) {
	dir := t.TempDir()
	manual := "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT"
	f := fakeFirewall{ipt: map[string][]string{
		"iptables":  {"-P INPUT DROP", manual},
		"ip6tables": {"-P INPUT DROP"},
	}}
	udp := firewallPort{"::", "udp", 443}
	sync := func(ports ...firewallPort) {
		t.Helper()
		if err := reconcileFirewall(dir, ports, f.run); err != nil {
			t.Fatal(err)
		}
	}
	sync(udp, udp, firewallPort{"0.0.0.0", "tcp", 443})
	if len(f.writes) != 2 || !strings.HasPrefix(f.writes[0], "iptables -A INPUT -p udp -m udp --dport 443 -m comment --comment flyx-") ||
		!strings.HasPrefix(f.writes[1], "ip6tables -A INPUT -p udp -m udp --dport 443 ") {
		t.Fatal(f.writes)
	}
	sync(udp)
	if len(f.writes) != 2 {
		t.Fatalf("duplicate additions: %v", f.writes)
	}
	f.ipt["iptables"] = f.ipt["iptables"][:2]
	sync(udp)
	if len(f.writes) != 3 || f.writes[0] != f.writes[2] {
		t.Fatalf("lost rule not restored: %v", f.writes)
	}
	sync()
	sync()
	if !slices.Equal(f.ipt["iptables"], []string{"-P INPUT DROP", manual}) || len(f.ipt["ip6tables"]) != 1 {
		t.Fatal(f.ipt)
	}
}

func TestFirewallSeparateOwnersAndEditedRule(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	f := fakeFirewall{ipt: map[string][]string{"iptables": {"-P INPUT DROP"}}}
	ports := []firewallPort{{"192.0.2.1", "udp", 65535}}
	for _, dir := range []string{a, b} {
		if err := reconcileFirewall(dir, ports, f.run); err != nil {
			t.Fatal(err)
		}
	}
	rules := f.ipt["iptables"]
	if len(rules) != 3 || rules[1] == rules[2] || !strings.Contains(rules[1], "-d 192.0.2.1/32 -p udp -m udp --dport 65535 ") {
		t.Fatal(rules)
	}
	rules[1] = strings.Replace(rules[1], "192.0.2.1", "192.0.2.2", 1)
	edited := rules[1]
	for _, dir := range []string{a, b} {
		if err := reconcileFirewall(dir, nil, f.run); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(f.ipt["iptables"], []string{"-P INPUT DROP", edited}) {
		t.Fatal(f.ipt)
	}
}

func TestFirewallRespectsLocalPolicy(t *testing.T) {
	for _, tt := range []struct {
		policy, rule string
		conflict     bool
	}{
		{"ACCEPT", "", false},
		{"DROP", "-A INPUT -s 203.0.113.1/32 -p tcp -m tcp --dport 8443 -j ACCEPT", true},
		{"DROP", "-A INPUT -p tcp -m tcp --dport 8443 -j DROP", true},
		{"DROP", "-A ufw-user-input -p tcp -m tcp --dport 8443 -j REJECT", true},
		{"DROP", "-A ufw-user-input -p tcp -m tcp --dport 8443 -j ACCEPT", false},
		{"DROP", "-A ufw-before-input -s 192.0.2.5/32 -p tcp -m tcp --dport 8443 -j ACCEPT", true},
		{"DROP", "-A INPUT -p tcp -m multiport --dports 80,443,8000:9000 -j ACCEPT", true},
		{"DROP", "-A INPUT -j company-whitelist", true},
		{"DROP", "-A INPUT -j ufw-custom-restricted", true},
		{"DROP", "-A INPUT -i eth1 -j ACCEPT", true},
		{"DROP", "-A INPUT -s 192.0.2.4/32 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT", true},
		{"DROP", "-A INPUT -m iprange --src-range 192.0.2.1-192.0.2.10 -j ACCEPT", true},
		{"DROP", "-A INPUT -j DROP", true},
	} {
		t.Run(tt.policy+tt.rule, func(t *testing.T) {
			f := fakeFirewall{ipt: map[string][]string{"iptables": {"-P INPUT " + tt.policy, tt.rule}}}
			err := reconcileFirewall(t.TempDir(), []firewallPort{{"0.0.0.0", "tcp", 8443}}, f.run)
			if (err != nil) != tt.conflict || len(f.writes) != 0 {
				t.Fatalf("error=%v writes=%v", err, f.writes)
			}
		})
	}
}

func TestFirewallYieldsToNewManualRules(t *testing.T) {
	for _, action := range []string{"ACCEPT", "DROP"} {
		dir := t.TempDir()
		f := fakeFirewall{ipt: map[string][]string{"iptables": {"-P INPUT DROP"}}}
		ports := []firewallPort{{"0.0.0.0", "udp", 15300}}
		if err := reconcileFirewall(dir, ports, f.run); err != nil || len(f.writes) != 1 {
			t.Fatalf("initial sync: %v %v", err, f.writes)
		}
		manual := "-A INPUT -s 192.0.2.1/32 -p udp -m udp --dport 15300 -j " + action
		f.ipt["iptables"] = append(f.ipt["iptables"], manual)
		if err := reconcileFirewall(dir, ports, f.run); err == nil {
			t.Fatal("missing conflict with manual rule")
		}
		if !slices.Equal(f.ipt["iptables"], []string{"-P INPUT DROP", manual}) {
			t.Fatal(f.ipt)
		}
	}
}

func TestFirewallUFW(t *testing.T) {
	f := fakeFirewall{ipt: map[string][]string{"ip6tables": {
		"-P INPUT DROP",
		"-A INPUT -j ufw6-before-input",
		"-A ufw6-before-input -i lo -j ACCEPT",
		"-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 130 -j ACCEPT",
		"-A ufw6-before-input -j ufw6-user-input",
		"-A ufw6-user-input -p tcp -m multiport --dports 80,443,8000:9000 -j ACCEPT",
	}}}
	err := reconcileFirewall(t.TempDir(), []firewallPort{{"2001:db8::1", "tcp", 15300}}, f.run)
	if err != nil || len(f.writes) != 1 || !strings.HasPrefix(f.writes[0], "ip6tables -A INPUT -d 2001:db8::1/128 -p tcp -m tcp --dport 15300 ") {
		t.Fatalf("err=%v writes=%v", err, f.writes)
	}
}

func TestFirewallDefersToCustomNftVerdicts(t *testing.T) {
	for _, rule := range []string{
		"ip saddr vmap @trusted",
		"ip saddr vmap { 192.0.2.5 : accept }",
		"ip saddr != 192.0.2.3 jump allowlist",
		"ip saddr @trusted queue num 0",
		"ip saddr @trusted accept",
	} {
		t.Run(rule, func(t *testing.T) {
			f := fakeFirewall{nft: fmt.Sprintf(`table inet host { # handle 1
	chain ingress { # handle 1
		type filter hook input priority 0; policy drop;
		%s # handle 4
	}
}
`, rule)}
			ports := []firewallPort{{"0.0.0.0", "tcp", 8443}}
			if err := reconcileFirewall(t.TempDir(), ports, f.run); err == nil || len(f.writes) != 0 {
				t.Fatalf("custom policy widened: %v %v", err, f.writes)
			}
		})
	}
}

func TestFirewallNativeNft(t *testing.T) {
	dir := t.TempDir()
	const template = `table ip filter { # handle 1
	chain INPUT { # handle 1
		type filter hook input priority 0; policy drop;
	}
}
table inet host { # handle 2
	chain ingress { # handle 1
		type filter hook input priority 0; policy drop;
		iifname "lo" accept # handle 5
		ct state 0x2,0x4 accept # handle 6
		ip saddr 192.0.2.1 tcp dport 443 accept # handle 10
		udp dport 53 accept # handle 11
		%s
	}
}
`
	f := fakeFirewall{ipt: map[string][]string{"iptables": {"-P INPUT ACCEPT"}}, nft: fmt.Sprintf(template, "")}
	ports := []firewallPort{{"::", "udp", 15300}, {"2001:db8::1", "tcp", 4433}, {"::", "udp", 53}}
	if err := reconcileFirewall(dir, ports, f.run); err != nil {
		t.Fatal(err)
	}
	if len(f.writes) != 1 || strings.Count(f.writes[0], "\n") != 3 {
		t.Fatal(f.writes)
	}
	const prefix = "add rule inet host ingress "
	for _, want := range []string{"meta nfproto 2 udp dport 15300", "meta nfproto 10 udp dport 15300", "ip6 daddr 2001:db8::1 tcp dport 4433"} {
		if !strings.Contains(f.writes[0], prefix+want+` accept comment "flyx-`) {
			t.Fatal(f.writes)
		}
	}
	var rules []string
	for i, line := range strings.Split(strings.TrimSpace(f.writes[0]), "\n") {
		rules = append(rules, fmt.Sprintf("%s # handle %d", strings.TrimPrefix(line, prefix), i+20))
	}
	f.nft = fmt.Sprintf(template, strings.Join(rules, "\n"))
	if err := reconcileFirewall(dir, ports, f.run); err != nil || len(f.writes) != 1 {
		t.Fatalf("native rules not stable: %v %v", err, f.writes)
	}
	if err := reconcileFirewall(dir, append(ports, firewallPort{"0.0.0.0", "tcp", 443}), f.run); err == nil || len(f.writes) != 1 {
		t.Fatalf("source restriction ignored: %v %v", err, f.writes)
	}
	calls := 0
	reload := func(ctx context.Context, tool, stdin string, args ...string) (string, error) {
		if tool == "nft" && stdin == "" {
			calls++
			if calls == 2 {
				return fmt.Sprintf(template, "tcp dport 2200 accept # handle 20"), nil
			}
		}
		return f.run(ctx, tool, stdin, args...)
	}
	if err := reconcileFirewall(dir, nil, reload); err == nil || len(f.writes) != 1 {
		t.Fatalf("stale handles used after reload: %v %v", err, f.writes)
	}
	f.nft = strings.Replace(f.nft, "2001:db8::1", "2001:db8::2", 1)
	if err := reconcileFirewall(dir, nil, f.run); err != nil || len(f.writes) != 2 {
		t.Fatalf("native cleanup: %v %v", err, f.writes)
	}
	if strings.Count(f.writes[1], "delete rule inet host ingress handle 2") != 2 {
		t.Fatal(f.writes)
	}
}

func TestFirewallRetriesAndInvalidInput(t *testing.T) {
	dir := t.TempDir()
	f := fakeFirewall{ipt: map[string][]string{"iptables": {"-P INPUT DROP"}}, fail: true}
	for _, p := range []firewallPort{
		{"127.0.0.1", "tcp", 443}, {"::1", "udp", 443}, {"192.168.1.1", "udp", 443}, {"100.64.0.1", "udp", 443},
		{"::ffff:10.0.0.1", "udp", 443}, {"fe80::1%lo", "tcp", 443}, {"::; flush ruleset", "tcp", 443},
		{"::", "tcp; reboot", 443}, {"::", "tcp", 0}, {"::", "tcp", 65536},
	} {
		if err := reconcileFirewall(dir, []firewallPort{p}, f.run); err == nil {
			t.Fatalf("accepted %v", p)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) > 0 {
		t.Fatal(entries)
	}
	p := []firewallPort{{"0.0.0.0", "tcp", 443}}
	if err := reconcileFirewall(dir, p, f.run); err == nil {
		t.Fatal("missing error")
	}
	f.fail = false
	if err := reconcileFirewall(dir, p, f.run); err != nil || len(f.writes) != 1 {
		t.Fatalf("retry: %v %v", err, f.writes)
	}
	if err := os.WriteFile(filepath.Join(dir, "firewall.owner"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileFirewall(dir, nil, f.run); err == nil || len(f.writes) != 1 {
		t.Fatalf("corrupt owner allowed cleanup: %v %v", err, f.writes)
	}
}
