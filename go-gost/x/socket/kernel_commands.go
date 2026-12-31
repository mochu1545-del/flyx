package socket

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"

	"github.com/go-gost/x/kernel"
)

// handleKernelCommand dispatches proxy-kernel commands. They are deliberately
// not mutation commands: an install may download for minutes and must not
// block forwarding changes behind the shared mutation queue.
func handleKernelCommand(cmdType string, data interface{}) (interface{}, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("序列化数据失败: %v", err)
	}
	m := kernel.Default()
	switch cmdType {
	case "KernelPickTsubasaTun":
		var req struct {
			Exclude []string `json:"exclude"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, fmt.Errorf("解析 TUN 网段排除列表失败: %w", err)
		}
		addr, err := kernel.PickTsubasaTun(req.Exclude)
		if err != nil {
			return nil, err
		}
		return map[string]string{"addr": addr}, nil
	case "KernelPickUDPPort":
		var req struct {
			Exclude []int `json:"exclude"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, fmt.Errorf("解析 UDP 端口排除列表失败: %w", err)
		}
		for range 64 {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				return nil, fmt.Errorf("申请本机 UDP 端口失败: %w", err)
			}
			port := conn.LocalAddr().(*net.UDPAddr).Port
			if err := conn.Close(); err != nil {
				return nil, err
			}
			if !slices.Contains(req.Exclude, port) {
				return map[string]int{"port": port}, nil
			}
		}
		return nil, fmt.Errorf("未找到可用的本机 UDP 端口")
	case "KernelApply":
		var req kernel.ApplyRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, fmt.Errorf("解析内核配置失败: %v", err)
		}
		return m.Apply(req)
	case "KernelControl":
		var req struct {
			Type   string `json:"type"`
			Action string `json:"action"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, fmt.Errorf("解析内核操作失败: %v", err)
		}
		return m.Control(req.Type, req.Action)
	case "KernelStatus":
		var req struct {
			Logs string `json:"logs"`
		}
		_ = json.Unmarshal(raw, &req)
		return m.Status(req.Logs), nil
	case "KernelMuxApply":
		var cfg kernel.MuxConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("解析端口复用配置失败: %v", err)
		}
		return m.ApplyMux(cfg)
	}
	return nil, fmt.Errorf("未知命令类型: %s", cmdType)
}
