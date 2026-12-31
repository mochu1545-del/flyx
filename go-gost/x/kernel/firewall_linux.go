package kernel

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func syncInboundFirewall(baseDir string, desired []firewallPort) error {
	return reconcileFirewall(baseDir, desired, runFirewall)
}

func runFirewall(ctx context.Context, tool, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w %.512s", tool, err, strings.TrimSpace(stderr.String()))
	}
	if tool == "nft" && stderr.Len() > 0 {
		return string(out) + "\n" + stderr.String(), nil
	}
	return string(out), nil
}
