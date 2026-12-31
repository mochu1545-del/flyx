package handler

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"go-backend/internal/kernel"
	"go-backend/internal/store/model"
)

func TestTsubasaPayload(t *testing.T) {
	agent := newCleanupAgent(t)
	h := agent.h
	install := postJSON(t, http.HandlerFunc(h.kernelInstall), "", "/api/v1/kernel/install",
		map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": "latest"})
	if install.Code != 0 {
		t.Fatal(install.Msg)
	}
	create := postJSON(t, http.HandlerFunc(h.inboundCreate), "", "/api/v1/inbound/create", map[string]any{
		"nodeId": 1, "kernelType": "tsubasa", "name": "game", "protocol": "tsubasa", "port": 15300,
		"settings": map[string]any{"tsubasaUpstream": "127.0.0.1:51820", "tsubasaFec": false},
	})
	if create.Code != 0 {
		t.Fatal(create.Msg)
	}
	commands := agent.commandsOfType("KernelApply")
	if len(commands) != 2 {
		t.Fatalf("expected install and inbound apply, got %d commands", len(commands))
	}
	var applies [2]struct {
		kernel.Rendered
		Enabled  bool
		Version  string
		Download struct{ URL string }
		Ports    []struct {
			InboundID int64
			Port      int
			Network   string
		}
	}
	for i, cmd := range commands {
		if err := json.Unmarshal(cmd.Data, &applies[i]); err != nil {
			t.Fatal(err)
		}
	}
	idle, active := applies[0], applies[1]
	if idle.Version != "314.03" || idle.Enabled || len(idle.Processes) != 0 {
		t.Fatal("install must pin the version and stay idle without inbounds")
	}
	if !active.Enabled || active.Hash == "" || active.Hash == idle.Hash || len(active.Ports) != 1 ||
		active.Ports[0].Port != 15300 || active.Ports[0].Network != "udp" {
		t.Fatal("invalid active kernel state or UDP counters")
	}
	if len(active.Files) != 0 || len(active.Processes) != 1 || !slices.Contains(active.Processes[0].Args, "-fec=false") ||
		active.Processes[0].Env["TSUBASA_PASSWORD"] == "" {
		t.Fatal("explicit FEC setting or process lost after persistence")
	}
	_, proxy := h.getGithubProxyConfig()
	url := strings.TrimPrefix(active.Download.URL, proxy+"/")
	if _, err := parseGHMirrorPath(strings.ReplaceAll(url, "{ARCH}", "amd64"), ""); err != nil {
		t.Errorf("panel mirror rejected official Tsubasa URL: %v", err)
	}
	row, err := h.repo.GetNodeInbound(active.Ports[0].InboundID)
	if err != nil || row == nil {
		t.Fatalf("missing persisted inbound: %v", err)
	}
	if got := reachProbeHost(row, func(*model.NodeInbound) (string, bool) { return "192.0.2.1", true }); got != "" {
		t.Error("UDP inbound would be probed over TCP")
	}
	if endpoints, _ := h.inboundEndpoints([]model.NodeInbound{*row}); len(endpoints) != 0 {
		t.Error("Tsubasa advertised an unsupported share endpoint")
	}
	row.DefaultBlock = 1
	if h.validateChain(*row, kernel.TypeTsubasa) == nil {
		t.Error("accepted unsupported default block rule")
	}
}
