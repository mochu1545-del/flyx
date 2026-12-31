package handler

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"go-backend/internal/http/response"
	"go-backend/internal/kernel"
	"go-backend/internal/ws"
)

func TestTsubasaTunVersionGate(t *testing.T) {
	a := newCleanupAgentWithReply(t, func(cmd cleanupAgentCommand) ws.CommandResult {
		if cmd.Type == "KernelPickTsubasaTun" {
			return ws.CommandResult{Success: true, Data: map[string]any{"addr": "10.91.3.1/24"}}
		}
		return ws.CommandResult{Success: true}
	})
	h := a.h
	install := func(version string) response.R {
		return postJSON(t, http.HandlerFunc(h.kernelInstall), "", "/api/v1/kernel/install",
			map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": version})
	}
	if got := install("313.90"); got.Code != 0 {
		t.Fatal(got.Msg)
	}
	const password = "legacy-udp-password"
	req := map[string]any{
		"nodeId": 1, "kernelType": "tsubasa", "name": "legacy", "protocol": "tsubasa", "port": 30000,
		"settings": map[string]any{"tsubasaMode": "tun"},
	}
	blocked := postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", req)
	if blocked.Code == 0 || !strings.Contains(blocked.Msg, "314.03") || len(a.commandsOfType("KernelPickTsubasaTun")) != 0 {
		t.Fatalf("unsafe TUN creation: %v", blocked.Msg)
	}
	req["settings"] = map[string]any{"tsubasaUpstream": "127.0.0.1:51820", "tsubasaFec": false, "password": password}
	created := postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", req)
	if created.Code != 0 {
		t.Fatal(created.Msg)
	}
	id := int64(created.Data.(map[string]any)["id"].(float64))
	req["id"] = id
	edit := func() response.R {
		return postJSON(t, http.HandlerFunc(h.inboundUpdate), "", "/api/v1/inbound/update", req)
	}
	req["settings"] = map[string]any{"tsubasaMode": "udp"}
	if got := edit(); got.Code != 0 {
		t.Fatal(got.Msg)
	}
	before, err := h.repo.GetNodeInbound(id)
	if err != nil || before == nil {
		t.Fatal("missing UDP inbound")
	}
	legacy, err := inboundFromModel(*before)
	if err != nil || legacy.Settings.Password != password || legacy.Settings.TsubasaFEC == nil || *legacy.Settings.TsubasaFEC ||
		legacy.Settings.TsubasaUpstream != "127.0.0.1:51820" || legacy.Port != 30000 {
		t.Fatal("choosing explicit UDP lost legacy settings")
	}
	req["settings"] = map[string]any{"tsubasaMode": "tun"}
	applies := len(a.commandsOfType("KernelApply"))
	got := edit()
	after, err := h.repo.GetNodeInbound(id)
	if got.Code == 0 || !strings.Contains(got.Msg, "314.03") || err != nil || after == nil || after.Settings != before.Settings ||
		len(a.commandsOfType("KernelPickTsubasaTun")) != 0 || len(a.commandsOfType("KernelApply")) != applies {
		t.Errorf("unsafe UDP to TUN switch: %v", got.Msg)
	}
	if got := install("v314.03"); got.Code != 0 {
		t.Fatal(got.Msg)
	}
	if got := edit(); got.Code != 0 {
		t.Fatal(got.Msg)
	}
	if got := install("314.04"); got.Code != 0 {
		t.Fatal(got.Msg)
	}
	applies = len(a.commandsOfType("KernelApply"))
	for _, version := range []string{"314.02", "313.90"} {
		got := install(version)
		k, err := h.repo.GetNodeKernelByType(1, kernel.TypeTsubasa)
		if got.Code == 0 || !strings.Contains(got.Msg, "314.03") || err != nil || k == nil || k.Version != "314.04" ||
			len(a.commandsOfType("KernelApply")) != applies {
			t.Errorf("unsafe downgrade to %s: %v", version, got.Msg)
		}
	}
	req["settings"] = map[string]any{"tsubasaMode": "udp", "tsubasaUpstream": "127.0.0.1:51820"}
	if got := edit(); got.Code != 0 {
		t.Fatal(got.Msg)
	}
	if got := install("313.90"); got.Code != 0 {
		t.Fatal(got.Msg)
	}
}

func TestTsubasaTunEnableRequiresUpgrade(t *testing.T) {
	a := newCleanupAgent(t)
	h := a.h
	k := seedChainKernel(t, h.repo, 1, kernel.TypeTsubasa)
	if err := h.repo.UpdateNodeKernelFields(k.ID, map[string]any{"version": "313.91", "enabled": 0}); err != nil {
		t.Fatal(err)
	}
	row := seedChainInbound(t, h.repo, k, "tun", kernel.Inbound{
		Protocol: kernel.ProtocolTsubasa, Port: 30000, Settings: kernel.Settings{TsubasaMode: "tun", TsubasaTunAddr: "10.91.3.1/24"},
	}, 0)
	for _, action := range []string{"start", "restart"} {
		got := postJSON(t, http.HandlerFunc(h.kernelControl), "", "/api/v1/kernel/control", map[string]any{"id": k.ID, "action": action})
		if got.Code == 0 || !strings.Contains(got.Msg, "314.03") {
			t.Errorf("unsafe kernel %s: %v", action, got.Msg)
		}
	}
	stored, err := h.repo.GetNodeKernel(k.ID)
	if err != nil || stored == nil || stored.Enabled != 0 || len(a.commandsOfType("KernelControl")) != 0 {
		t.Fatal("incompatible kernel started or changed state")
	}
	row.Enabled = 0
	if err := h.repo.SaveNodeInbound(row); err != nil {
		t.Fatal(err)
	}
	got := postJSON(t, http.HandlerFunc(h.inboundToggle), "", "/api/v1/inbound/toggle", map[string]any{"id": row.ID, "enabled": true})
	if got.Code == 0 || !strings.Contains(got.Msg, "314.03") {
		t.Errorf("unsafe enable: %v", got.Msg)
	}
	got = postJSON(t, http.HandlerFunc(h.inboundBatchToggle), "", "/api/v1/inbound/batch-toggle", map[string]any{"ids": []int64{row.ID}, "enabled": true})
	var batch batchOperationResult
	if remarshal(got.Data, &batch) != nil || batch.FailCount != 1 || len(batch.Failures) != 1 || !strings.Contains(batch.Failures[0].Reason, "314.03") {
		t.Errorf("expected upgrade guidance for batch enable: %v", got.Data)
	}
	saved, err := h.repo.GetNodeInbound(row.ID)
	if err != nil || saved == nil || saved.Enabled != 0 || len(a.commandsOfType("KernelApply")) != 0 {
		t.Fatal("incompatible TUN was enabled or dispatched")
	}
	got = postJSON(t, http.HandlerFunc(h.kernelInstall), "", "/api/v1/kernel/install", map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": "314.03"})
	if got.Code != 0 {
		t.Fatal(got.Msg)
	}
	got = postJSON(t, http.HandlerFunc(h.inboundToggle), "", "/api/v1/inbound/toggle", map[string]any{"id": row.ID, "enabled": true})
	saved, err = h.repo.GetNodeInbound(row.ID)
	if got.Code != 0 || err != nil || saved == nil || saved.Enabled != 1 || len(a.commandsOfType("KernelApply")) != 2 {
		t.Fatal("upgrade did not allow enabling the TUN")
	}
}

func TestTsubasaTunReservesWireGuardSubnets(t *testing.T) {
	a := newCleanupAgentWithReply(t, func(cmd cleanupAgentCommand) ws.CommandResult {
		if cmd.Type == "KernelPickTsubasaTun" {
			var args struct{ Exclude []string }
			if err := json.Unmarshal(cmd.Data, &args); err != nil {
				t.Error(err)
			}
			slices.Sort(args.Exclude)
			if !slices.Equal(args.Exclude, []string{"10.91.3.1/24", "172.29.4.1/24"}) {
				t.Errorf("unexpected excluded WireGuard subnets: %v", args.Exclude)
			}
			return ws.CommandResult{Success: true, Data: map[string]any{"addr": "172.29.4.1/24"}}
		}
		return ws.CommandResult{Success: true}
	})
	h := a.h
	wg := seedChainKernel(t, h.repo, 1, kernel.TypeSingbox)
	other := seedChainKernel(t, h.repo, 2, kernel.TypeSingbox)
	for i, addr := range []string{"10.91.3.7", "172.29.4.2", "203.0.113.2", "192.168.1.2"} {
		if i == 3 {
			wg = other
		}
		row := seedChainInbound(t, h.repo, wg, "wg", kernel.Inbound{
			Protocol: kernel.ProtocolWireGuard, Port: 51820 + i, Settings: kernel.Settings{PeerAddress: addr},
		}, 0)
		if i == 1 {
			row.Enabled = 0
			if err := h.repo.SaveNodeInbound(row); err != nil {
				t.Fatal(err)
			}
		}
	}
	got := postJSON(t, http.HandlerFunc(h.kernelInstall), "", "/api/v1/kernel/install", map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": "314.03"})
	if got.Code != 0 {
		t.Fatal(got.Msg)
	}
	got = postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", map[string]any{
		"nodeId": 1, "name": "tun", "protocol": "tsubasa", "kernelType": "tsubasa", "port": 30000,
		"settings": map[string]any{"tsubasaMode": "tun"},
	})
	if got.Code == 0 || !strings.Contains(got.Msg, "TUN") || len(a.commandsOfType("KernelPickTsubasaTun")) != 1 {
		t.Fatalf("accepted disabled WireGuard subnet: %v", got.Msg)
	}
}

func TestTsubasaTunSaveAndSwitch(t *testing.T) {
	a := newCleanupAgentWithReply(t, func(cmd cleanupAgentCommand) ws.CommandResult {
		switch cmd.Type {
		case "KernelPickTsubasaTun":
			var args struct{ Exclude []string }
			if err := json.Unmarshal(cmd.Data, &args); err != nil {
				t.Error(err)
			}
			addr := "10.91.3.1/24"
			if slices.Contains(args.Exclude, addr) {
				addr = "10.91.4.1/24"
			}
			return ws.CommandResult{Success: true, Data: map[string]any{"addr": addr}}
		case "KernelPickUDPPort":
			return ws.CommandResult{Success: true, Data: map[string]any{"port": 51820}}
		}
		return ws.CommandResult{Success: true}
	})
	h := a.h
	installed := postJSON(t, http.HandlerFunc(h.kernelInstall), "", "/api/v1/kernel/install", map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": "314.03"})
	if installed.Code != 0 {
		t.Fatal(installed.Msg)
	}
	save := func(id int64, port int, s map[string]any) kernel.Inbound {
		t.Helper()
		endpoint := h.inboundCreate
		if id != 0 {
			endpoint = h.inboundUpdate
		}
		got := postJSON(t, http.HandlerFunc(endpoint), "", "/api/v1/inbound/save", map[string]any{
			"id": id, "nodeId": 1, "name": "yamabiko", "protocol": "tsubasa", "kernelType": "tsubasa", "port": port, "settings": s,
		})
		if got.Code != 0 {
			t.Fatal(got.Msg)
		}
		row, err := h.repo.GetNodeInbound(int64(got.Data.(map[string]any)["id"].(float64)))
		if err != nil || row == nil {
			t.Fatalf("read inbound: %v", err)
		}
		in, err := inboundFromModel(*row)
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	first := save(0, 30000, map[string]any{"tsubasaMode": "tun", "tsubasaUpstream": "127.0.0.1:51820", "tsubasaTunAddr": "10.1.1.1/24", "tsubasaFec": false})
	if first.Settings.TsubasaTunAddr != "10.91.3.1/24" || first.Settings.TsubasaUpstream != "" || len(first.Settings.Password) < 16 {
		t.Fatal("unsafe or incomplete stored TUN settings")
	}
	second := save(0, 30001, map[string]any{"tsubasaMode": "tun"})
	edited := save(first.ID, 30002, nil)
	if second.Settings.TsubasaTunAddr != "10.91.4.1/24" || edited.Settings.TsubasaTunAddr != first.Settings.TsubasaTunAddr ||
		edited.Settings.Password != first.Settings.Password || len(a.commandsOfType("KernelPickTsubasaTun")) != 2 || len(a.commandsOfType("KernelPickUDPPort")) != 0 {
		t.Fatal("edit or concurrent allocation changed TUN settings")
	}
	blank := save(first.ID, 30002, map[string]any{"tsubasaMode": "", "password": ""})
	if !blank.Settings.TsubasaTUN() || blank.Settings.Password != first.Settings.Password || blank.Settings.TsubasaTunAddr != first.Settings.TsubasaTunAddr {
		t.Fatal("a blank mode must not implicitly switch a gateway to UDP")
	}
	switched := save(first.ID, 30002, map[string]any{"tsubasaMode": "udp", "tsubasaUpstream": ""})
	if switched.Settings.TsubasaTunAddr != "" || switched.Settings.TsubasaUpstream != "127.0.0.1:51820" ||
		switched.Settings.Password == first.Settings.Password || len(switched.Settings.Password) < 16 {
		t.Fatal("TUN to UDP switch must allocate an upstream and rotate a blank password")
	}
	commands := a.commandsOfType("KernelApply")
	var apply kernel.Rendered
	if err := json.Unmarshal(commands[len(commands)-1].Data, &apply); err != nil || len(apply.Processes) != 2 ||
		!slices.Contains(apply.Processes[0].Args, "127.0.0.1:51820") || !slices.Contains(apply.Processes[1].Args, "10.91.4.1/24") {
		t.Fatal("mixed apply did not match stored settings")
	}
	again := save(first.ID, 30002, map[string]any{"tsubasaMode": "tun"})
	if again.Settings.TsubasaTunAddr != "10.91.3.1/24" || again.Settings.TsubasaUpstream != "" || again.Settings.Password == switched.Settings.Password ||
		len(again.Settings.Password) < 16 || len(a.commandsOfType("KernelPickUDPPort")) != 1 {
		t.Fatal("UDP to TUN retained upstream or shared UDP credentials")
	}
	const password = "explicit-password-123"
	explicit := save(first.ID, 30002, map[string]any{"tsubasaMode": "udp", "password": password, "tsubasaUpstream": "127.0.0.1:51820"})
	if explicit.Settings.Password != password {
		t.Fatal("mode change ignored an explicit password")
	}
}

func TestTsubasaTunRejectedBeforeSave(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply ws.CommandResult
	}{
		{"unsupported", ws.CommandResult{Message: "未知命令类型"}},
		{"missing", ws.CommandResult{Success: true}},
		{"unsafe", ws.CommandResult{Success: true, Data: map[string]any{"addr": "203.0.113.1/24"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newCleanupAgentWithReply(t, func(cmd cleanupAgentCommand) ws.CommandResult {
				if cmd.Type == "KernelPickTsubasaTun" {
					return tc.reply
				}
				return ws.CommandResult{Success: true}
			})
			h := a.h
			installed := postJSON(t, http.HandlerFunc(h.kernelInstall), "", "/api/v1/kernel/install", map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": "314.03"})
			if installed.Code != 0 {
				t.Fatal(installed.Msg)
			}
			got := postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", map[string]any{
				"nodeId": 1, "name": "unsafe", "protocol": "tsubasa", "kernelType": "tsubasa", "port": 30000,
				"settings": map[string]any{"tsubasaMode": "tun", "tsubasaTunAddr": "10.20.30.1/24"},
			})
			rows, err := h.repo.ListNodeInboundsByNode(1)
			if got.Code == 0 || !strings.Contains(got.Msg, "TUN") || err != nil || len(rows) != 0 || len(a.commandsOfType("KernelPickUDPPort")) != 0 {
				t.Fatalf("unsafe allocation result: %v", got.Msg)
			}
		})
	}
}
