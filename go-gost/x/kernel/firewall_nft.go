package kernel

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var nftFirewallName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_-]*$")

func reconcileNft(ctx context.Context, run firewallRunner, available map[string]bool, owner string, ports map[firewallPort]bool) error {
	list := func() (string, error) {
		return run(ctx, "nft", "", "-a", "-n", "-s", "-t", "list", "ruleset")
	}
	out, err := list()
	if err != nil {
		return err
	}
	var batch strings.Builder
	var deleting bool
	for _, c := range nftInputChains(out) {
		if c.family == "inet" && (c.table == nftTable || c.table == legacyNftTable) {
			continue
		}
		if c.table == "firewalld" {
			if len(ports) > 0 {
				err = errors.Join(err, errors.New("检测到 firewalld，请在节点上手动检查入站端口"))
			}
			continue
		}
		if c.table == "filter" && c.name == "INPUT" && c.family != "inet" {
			tool := "iptables"
			if c.family == "ip6" {
				tool = "ip6tables"
			}
			if available[tool] {
				continue
			}
			if strings.Contains(out, "table "+c.family+" filter is managed by iptables-nft") {
				err = errors.Join(err, fmt.Errorf("请使用 %s 管理 %s filter", tool, c.family))
				continue
			}
		}
		if !nftFirewallName.MatchString(c.table) || !nftFirewallName.MatchString(c.name) {
			err = errors.Join(err, errors.New("不支持该 nftables 表名或链名，请手动检查节点防火墙"))
			continue
		}
		remove, add, conflict := c.plan(owner, ports)
		err = errors.Join(err, conflict)
		for _, r := range remove {
			handle, parseErr := strconv.ParseUint(r.handle, 10, 64)
			if parseErr != nil || handle == 0 {
				return errors.New("无法识别 nftables 规则句柄，请手动检查节点防火墙")
			}
			deleting = true
			fmt.Fprintf(&batch, "delete rule %s %s %s handle %d\n", c.family, c.table, c.name, handle)
		}
		for _, spec := range add {
			fmt.Fprintf(&batch, "add rule %s %s %s %s\n", c.family, c.table, c.name, spec)
		}
	}
	if batch.Len() == 0 {
		return err
	}
	// A reload can reuse handles. Abort the batch if the snapshot changed.
	if deleting {
		fresh, listErr := list()
		if listErr != nil {
			return listErr
		}
		if out != fresh {
			return errors.New("nftables 规则已变化，稍后重试")
		}
	}
	_, applyErr := run(ctx, "nft", batch.String(), "-f", "-")
	return errors.Join(err, applyErr)
}

func nftInputChains(out string) []firewallChain {
	var chains []firewallChain
	var family, table, name string
	var chain *firewallChain
	for _, raw := range strings.Split(out, "\n") {
		line, handle, _ := strings.Cut(strings.TrimSpace(raw), " # handle ")
		f := strings.Fields(line)
		switch {
		case len(f) == 4 && f[0] == "table" && f[3] == "{":
			family, table, chain = f[1], f[2], nil
		case len(f) == 3 && f[0] == "chain" && f[2] == "{":
			name, chain = f[1], nil
		case line == "}":
			chain = nil
		case strings.HasPrefix(line, "type filter hook input ") && (family == "ip" || family == "ip6" || family == "inet"):
			chains = append(chains, firewallChain{family: family, table: table, name: name, drop: strings.Contains(line, "policy drop;")})
			chain = &chains[len(chains)-1]
		case chain != nil && line != "" && !strings.HasPrefix(line, "#"):
			chain.rules = append(chain.rules, firewallRule{spec: line, handle: handle})
		}
	}
	return chains
}
