package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"go-backend/internal/kernel"
	"go-backend/internal/store/model"
	"go-backend/internal/ws"
)

func tsubasaPortAgent(t *testing.T, pick func([]int) ws.CommandResult) *cleanupAgent {
	t.Helper()
	a := newCleanupAgentWithReply(t, func(cmd cleanupAgentCommand) ws.CommandResult {
		if cmd.Type != "KernelPickUDPPort" {
			return ws.CommandResult{Success: true}
		}
		var req struct{ Exclude []int }
		if err := json.Unmarshal(cmd.Data, &req); err != nil {
			t.Errorf("bad port request: %v", err)
			return ws.CommandResult{Message: "bad request"}
		}
		return pick(req.Exclude)
	})
	install := postJSON(t, http.HandlerFunc(a.h.kernelInstall), "", "/api/v1/kernel/install",
		map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": "314.03"})
	if install.Code != 0 {
		t.Fatal(install.Msg)
	}
	return a
}

func TestTsubasaAutoTarget(t *testing.T) {
	a := tsubasaPortAgent(t, func(exclude []int) ws.CommandResult {
		if !slices.Contains(exclude, 30000) || !slices.Contains(exclude, 51000) {
			t.Errorf("missing public or managed port in %v", exclude)
		}
		return ws.CommandResult{Success: true, Data: map[string]any{"port": 51820}}
	})
	h := a.h
	box := model.NodeKernel{NodeID: 1, KernelType: kernel.TypeSingbox, Version: "1.14.0", Enabled: 1}
	if err := h.repo.CreateNodeKernel(&box); err != nil {
		t.Fatal(err)
	}
	if err := h.repo.CreateNodeInbound(&model.NodeInbound{NodeID: 1, KernelID: box.ID, Name: "managed", Port: 51000}); err != nil {
		t.Fatal(err)
	}
	create := postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", map[string]any{
		"nodeId": 1, "kernelType": "tsubasa", "name": "auto", "protocol": "tsubasa",
		"settings": map[string]any{"tsubasaUpstream": "  "},
	})
	const target = "127.0.0.1:51820"
	if create.Code != 0 || create.Data.(map[string]any)["tsubasaUpstream"] != target {
		t.Fatalf("unexpected create response: %+v", create)
	}
	id := int64(create.Data.(map[string]any)["id"].(float64))
	row, err := h.repo.GetNodeInbound(id)
	if err != nil || row == nil || row.Port != 30000 {
		t.Fatalf("missing single-port inbound: %v", err)
	}
	in, err := inboundFromModel(*row)
	if err != nil || in.Settings.TsubasaUpstream != target || len(in.Settings.Password) < 16 {
		t.Fatal("auto target or generated password was not saved")
	}
	commands := a.commandsOfType("KernelApply")
	var active kernel.Rendered
	if err := json.Unmarshal(commands[len(commands)-1].Data, &active); err != nil || len(active.Processes) != 1 ||
		!slices.Contains(active.Processes[0].Args, target) || active.Processes[0].Env["TSUBASA_PASSWORD"] != in.Settings.Password {
		t.Fatal("saved target and credentials did not reach the node")
	}
	edit := postJSON(t, http.HandlerFunc(h.inboundUpdate), "", "/api/v1/inbound/update", map[string]any{
		"id": id, "name": "edited", "port": 30000, "protocol": "tsubasa",
	})
	if edit.Code != 0 || edit.Data.(map[string]any)["tsubasaUpstream"] != target || len(a.commandsOfType("KernelPickUDPPort")) != 1 {
		t.Fatalf("edit changed or reallocated the target: %+v", edit)
	}
	updated, err := h.repo.GetNodeInbound(id)
	if err != nil || updated == nil || updated.Settings != row.Settings {
		t.Fatal("edit changed the existing target or password")
	}
	wg := postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", map[string]any{
		"nodeId": 1, "kernelType": "singbox", "name": "wg", "protocol": "wireguard", "port": 51820,
	})
	if wg.Code != 0 || wg.Data.(map[string]any)["tsubasaUpstream"] != nil {
		t.Fatalf("target should be available for WireGuard: %+v", wg)
	}
}

func TestTsubasaManualTargetWithAutoListen(t *testing.T) {
	a := tsubasaPortAgent(t, func([]int) ws.CommandResult {
		t.Error("manual target requested an automatic port")
		return ws.CommandResult{}
	})
	if err := a.h.repo.UpdateNode(1, "relay", "127.0.0.1", nil, nil, "51820-51821",
		nil, nil, nil, nil, nil, "", 0, 0, 0, "", "", 1, nil); err != nil {
		t.Fatal(err)
	}
	got := postJSON(t, http.HandlerFunc(a.h.inboundCreate), "", "/api/v1/inbound/create", map[string]any{
		"nodeId": 1, "kernelType": "tsubasa", "name": "manual", "protocol": "tsubasa",
		"settings": map[string]any{"tsubasaUpstream": "localhost:51820"},
	})
	rows, err := a.h.repo.ListNodeInboundsByNode(1)
	if got.Code != 0 || got.Data.(map[string]any)["tsubasaUpstream"] != "localhost:51820" || err != nil || len(rows) != 1 || rows[0].Port != 51821 {
		t.Fatalf("automatic listen port must avoid the manual target: %+v %v", got, err)
	}
}

func TestTsubasaAutoTargetRejectsInvalidReply(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply ws.CommandResult
	}{
		{"old agent", ws.CommandResult{Message: "未知命令类型: KernelPickUDPPort"}},
		{"missing", ws.CommandResult{Success: true}},
		{"out of range", ws.CommandResult{Success: true, Data: map[string]any{"port": 65536}}},
		{"fraction", ws.CommandResult{Success: true, Data: map[string]any{"port": 50000.5}}},
		{"self", ws.CommandResult{Success: true, Data: map[string]any{"port": 30000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tsubasaPortAgent(t, func([]int) ws.CommandResult { return tc.reply })
			got := postJSON(t, http.HandlerFunc(a.h.inboundCreate), "", "/api/v1/inbound/create", map[string]any{
				"nodeId": 1, "kernelType": "tsubasa", "name": "invalid", "protocol": "tsubasa", "port": 30000,
			})
			rows, err := a.h.repo.ListNodeInboundsByNode(1)
			if got.Code == 0 || !strings.Contains(got.Msg, "UDP") || err != nil || len(rows) != 0 || len(a.commandsOfType("KernelApply")) != 1 {
				t.Fatalf("invalid reply should prevent saving: %+v, rows=%d, err=%v", got, len(rows), err)
			}
		})
	}
}

func TestTsubasaOfflineTarget(t *testing.T) {
	a := tsubasaPortAgent(t, func([]int) ws.CommandResult { return ws.CommandResult{} })
	h := a.h
	h.wsServer = ws.NewServer(h.repo, "offline")
	req := map[string]any{"nodeId": 1, "kernelType": "tsubasa", "name": "offline", "protocol": "tsubasa", "port": 30000}
	got := postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", req)
	if got.Code == 0 || !strings.Contains(got.Msg, "不在线") {
		t.Fatalf("expected offline error: %+v", got)
	}
	const manual = "vpn.example.com:51820"
	req["settings"] = map[string]any{"tsubasaUpstream": manual}
	got = postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", req)
	if got.Code != 0 || !strings.Contains(got.Msg, "已保存") || got.Data.(map[string]any)["tsubasaUpstream"] != manual {
		t.Fatalf("manual target should save with a warning: %+v", got)
	}
}

func TestTsubasaConcurrentTargets(t *testing.T) {
	a := tsubasaPortAgent(t, func(exclude []int) ws.CommandResult {
		port := 51820
		for slices.Contains(exclude, port) {
			port++
		}
		return ws.CommandResult{Success: true, Data: map[string]any{"port": port}}
	})
	h := a.h
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, port := range []int{30000, 30001} {
		go func() {
			body := fmt.Sprintf(`{"nodeId":1,"kernelType":"tsubasa","name":"auto-%d","protocol":"tsubasa","port":%d}`, port, port)
			rec := httptest.NewRecorder()
			h.inboundCreate(rec, httptest.NewRequest(http.MethodPost, "/api/v1/inbound/create", strings.NewReader(body)))
			results <- rec
		}()
	}
	targets := map[string]bool{}
	for range 2 {
		var out struct {
			Code int
			Data struct{ TsubasaUpstream string }
		}
		rec := <-results
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Code != 0 {
			t.Fatalf("unexpected response: %s", rec.Body)
		}
		targets[out.Data.TsubasaUpstream] = true
	}
	if !targets["127.0.0.1:51820"] || !targets["127.0.0.1:51821"] {
		t.Fatalf("concurrent saves reused a target: %v", targets)
	}
}
