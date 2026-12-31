package kernel

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	ufwInputRule      = regexp.MustCompile(`^-A ufw6?-(before|user|after|reject|before-logging|after-logging|track)-input `)
	ufwJump           = regexp.MustCompile(`^ufw6?-((before|after)(-logging)?-input|(user|reject|track|skip-to-policy)-input|not-local|logging-(allow|deny))$`)
	establishedAccept = regexp.MustCompile(`^(ct state (established|related|0x2|0x4)(,(established|related|0x2|0x4))* accept|-A INPUT -m (conntrack --ctstate|state --state) (ESTABLISHED|RELATED)(,(ESTABLISHED|RELATED))* -j ACCEPT)$`)
	iptComment        = regexp.MustCompile(` -m comment --comment ("([^"\\]|\\.)*"|[^" ]+)`)
	nftCounter        = regexp.MustCompile(`(?:^| )counter( packets [0-9]+ bytes [0-9]+)?`)
	otherFirewallTag  = regexp.MustCompile(`\bcomment "?flyx-[0-9a-f]{12}-[0-9a-f]{24}"?`)
	dportSelector     = regexp.MustCompile(` (?:--)?dports? (\{[^}]*\}|[^ ]+)`)
)

func includesFirewallPort(selector string, port int) bool {
	for _, field := range strings.Split(strings.Trim(selector, "{} "), ",") {
		first, last, span := strings.Cut(strings.ReplaceAll(strings.TrimSpace(field), ":", "-"), "-")
		if !span {
			last = first
		}
		lo, errLo := strconv.Atoi(first)
		hi, errHi := strconv.Atoi(last)
		if errLo != nil || errHi != nil || (lo <= port && port <= hi) {
			return true
		}
	}
	return false
}

// Appending respects earlier drops, but would widen a source-limited ACCEPT
// under a DROP policy. Leave such ports to the administrator.
func (c firewallChain) check(manual []firewallRule, p firewallPort) (open, conflict bool) {
	match := c.match(p)
	wildcard := p
	wildcard.Listen = "0.0.0.0"
	if p.family() == "ip6" {
		wildcard.Listen = "::"
	}
	anyAddr := c.match(wildcard)
	for _, r := range manual {
		line := r.spec
		if c.table == "" {
			line = iptComment.ReplaceAllString(line, "")
			line = ufwInputRule.ReplaceAllString(line, "-A INPUT ")
		} else {
			line, _, _ = strings.Cut(line, " comment ")
			line = strings.TrimSpace(nftCounter.ReplaceAllString(line, ""))
			if strings.Contains(line, " vmap ") {
				return false, true
			}
		}
		allow := strings.TrimSuffix(strings.TrimSuffix(line, " -j ACCEPT"), " accept")
		if allow != line && (allow == match || allow == anyAddr || (c.family == "inet" && allow == p.Network+" dport "+strconv.Itoa(p.Port))) {
			if !otherFirewallTag.MatchString(r.spec) {
				open = true
			}
			continue
		}
		if (p.family() == "ip" && (strings.HasPrefix(line, "meta nfproto 10 ") || strings.HasPrefix(line, "ip6 "))) ||
			(p.family() == "ip6" && (strings.HasPrefix(line, "meta nfproto 2 ") || strings.HasPrefix(line, "ip "))) {
			continue
		}
		if strings.Contains(line, " ! ") || strings.Contains(line, " != ") {
			return false, true
		}
		if _, suffix, ok := strings.Cut(line, " -p "); ok {
			proto, _, _ := strings.Cut(suffix, " ")
			if proto != p.Network && proto != "all" {
				continue
			}
		}
		if (p.Network == "udp" && strings.Contains(line, "tcp dport ")) || (p.Network == "tcp" && strings.Contains(line, "udp dport ")) {
			continue
		}
		if selector := dportSelector.FindStringSubmatch(line); selector != nil {
			if includesFirewallPort(selector[1], p.Port) {
				return false, true
			}
			continue
		}
		switch {
		case strings.Contains(" "+line, " jump "), strings.Contains(" "+line, " goto "), strings.Contains(line, " -g "):
			return false, true
		case line == "drop", strings.HasPrefix(line, "reject"), line == "-A INPUT -j DROP", strings.HasPrefix(line, "-A INPUT -j REJECT"):
			return false, true
		case line == "accept", line == "-A INPUT -j ACCEPT", line == "-A INPUT -p "+p.Network+" -j ACCEPT", line == "meta l4proto "+p.Network+" accept":
			open = true
		case allow != line:
			if strings.Contains(line, " -i lo ") || strings.Contains(line, `iifname "lo"`) || strings.Contains(line, `iif "lo"`) ||
				establishedAccept.MatchString(line) || strings.HasPrefix(line, "icmp ") || strings.HasPrefix(line, "icmpv6 ") {
				continue
			}
			return false, true
		case c.table != "" && line != "" && !strings.HasSuffix(line, " drop"):
			return false, true
		}
		if _, suffix, ok := strings.Cut(line, " -j "); ok && !ufwJump.MatchString(suffix) {
			target, _, _ := strings.Cut(suffix, " ")
			switch target {
			case "ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "NFLOG":
			default:
				return false, true
			}
		}
	}
	return open, false
}
