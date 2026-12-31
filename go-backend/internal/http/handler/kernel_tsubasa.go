package handler

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"go-backend/internal/kernel"
	"go-backend/internal/store/model"
)

var tsubasaLocks sync.Map

// A downgrade must not race a TUN save between validation and persistence.
func lockTsubasa(nodeID int64) func() {
	v, _ := tsubasaLocks.LoadOrStore(nodeID, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return sync.OnceFunc(mu.Unlock)
}

func mergeTsubasaSettings(s *kernel.Settings, old kernel.Settings) {
	if s.TsubasaMode == "" {
		s.TsubasaMode = old.TsubasaMode
	}
	if s.TsubasaTUN() != old.TsubasaTUN() {
		return
	}
	if s.Password == "" {
		s.Password = old.Password
	}
	if s.TsubasaTUN() {
		s.TsubasaTunAddr = old.TsubasaTunAddr
		return
	}
	if strings.TrimSpace(s.TsubasaUpstream) == "" {
		s.TsubasaUpstream = old.TsubasaUpstream
	}
	if s.TsubasaFEC == nil {
		s.TsubasaFEC = old.TsubasaFEC
	}
}

func (h *Handler) checkTsubasaEnable(row *model.NodeInbound, enabled bool) error {
	if !enabled || row.Protocol != kernel.ProtocolTsubasa || isExternalInbound(row) {
		return nil
	}
	in, err := inboundFromModel(*row)
	if err != nil {
		return err
	}
	return h.checkTsubasaVersion(row.KernelID, in.Settings)
}

func (h *Handler) checkTsubasaVersion(kernelID int64, settings kernel.Settings) error {
	if !settings.TsubasaTUN() {
		return nil
	}
	k, err := h.repo.GetNodeKernel(kernelID)
	if err != nil {
		return err
	}
	if k == nil {
		return errors.New("内核不存在")
	}
	return settings.CheckTsubasaVersion(k.Version)
}

func (h *Handler) pickTsubasaTunAddr(nodeID int64) (string, error) {
	rows, err := h.repo.ListNodeInboundsByNode(nodeID)
	if err != nil {
		return "", err
	}
	var exclude []string
	for _, row := range rows {
		if row.Protocol != kernel.ProtocolTsubasa && row.Protocol != kernel.ProtocolWireGuard {
			continue
		}
		in, err := inboundFromModel(row)
		if err != nil {
			return "", err
		}
		if row.Protocol == kernel.ProtocolWireGuard {
			if server := in.Settings.WireGuardServerAddress(); net.ParseIP(server).IsPrivate() {
				exclude = append(exclude, server+"/24")
			}
		} else if in.Settings.TsubasaTUN() && in.Settings.TsubasaTunAddr != "" {
			exclude = append(exclude, in.Settings.TsubasaTunAddr)
		}
	}
	res, err := h.sendNodeCommand(nodeID, "KernelPickTsubasaTun", map[string][]string{"exclude": exclude}, false, false)
	if err != nil {
		return "", fmt.Errorf("分配 Yamabiko TUN 网段失败，请确认节点在线、已升级 Agent 并具备 TUN 网关权限: %w", err)
	}
	addr, _ := res.Data["addr"].(string)
	if addr == "" || slices.Contains(exclude, addr) {
		return "", errors.New("节点返回的 TUN 网段无效或已占用，请检查路由并重试")
	}
	return addr, nil
}
