package kernel

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

func reconcileIPTables(ctx context.Context, run firewallRunner, tool, owner string, ports map[firewallPort]bool) error {
	list, err := run(ctx, tool, "", "-w", "2", "-S")
	if err != nil {
		return err
	}
	c := firewallChain{family: "ip", name: "INPUT"}
	if tool == "ip6tables" {
		c.family = "ip6"
	}
	var found bool
	for _, line := range strings.Split(list, "\n") {
		switch {
		case line == "-P INPUT ACCEPT" || line == "-P INPUT DROP":
			c.drop = line == "-P INPUT DROP"
			found = true
		case strings.HasPrefix(line, "-A INPUT "), ufwInputRule.MatchString(line):
			c.rules = append(c.rules, firewallRule{spec: line})
		}
	}
	if !found {
		return fmt.Errorf("%s 未找到 INPUT 默认策略", tool)
	}
	remove, add, conflict := c.plan(owner, ports)
	for _, r := range remove {
		args := strings.Fields(r.spec)
		args[0] = "-D"
		if _, err := run(ctx, tool, "", append([]string{"-w", "2"}, args...)...); err != nil {
			return errors.Join(conflict, err)
		}
	}
	for _, spec := range add {
		if _, err := run(ctx, tool, "", append([]string{"-w", "2"}, strings.Fields(spec)...)...); err != nil {
			return errors.Join(conflict, err)
		}
	}
	return conflict
}
