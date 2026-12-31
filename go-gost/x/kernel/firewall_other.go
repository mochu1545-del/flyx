//go:build !linux

package kernel

func syncInboundFirewall(baseDir string, desired []firewallPort) error { return nil }
