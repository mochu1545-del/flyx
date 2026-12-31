package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"go-backend/internal/kernel"
	"go-backend/internal/store/model"
)

func TestTsubasaReleaseSelection(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	const releases = "/repos/AFK-in-RL/tsubasa/releases"
	var latest atomic.Value
	var lookups atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case releases:
			_, _ = w.Write([]byte(`[{"tag_name":"v315.03","prerelease":true},{"tag_name":"v315.02","draft":true},
				{"tag_name":"315.01"},{"tag_name":"v315.0"},{"tag_name":"v314.05-rc1"},{"tag_name":"v314.03"},
				{"tag_name":"v313.90"},{"tag_name":"v313.89"}]`))
		case releases + "/latest":
			lookups.Add(1)
			if body, _ := latest.Load().(string); body != "" {
				_, _ = w.Write([]byte(body))
			} else {
				w.WriteHeader(http.StatusBadGateway)
			}
		default:
			t.Errorf("unexpected upstream %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	previous := ghMirrorBases.api
	ghMirrorBases.api = upstream.URL
	t.Cleanup(func() {
		ghMirrorBases.api = previous
		kernelVersionCache.Lock()
		defer kernelVersionCache.Unlock()
		delete(kernelVersionCache.at, kernel.TypeTsubasa)
		delete(kernelVersionCache.items, kernel.TypeTsubasa)
	})

	info, _ := kernel.Lookup(kernel.TypeTsubasa)
	items, err := kernelReleaseVersions(info)
	if err != nil || len(items) != 2 || items[0].Version != "314.03" || items[1].Version != "313.90" {
		t.Fatalf("unexpected stable versions: %v, %v", items, err)
	}
	agent := newCleanupAgent(t)
	install := func(version string) bool {
		result := postJSON(t, http.HandlerFunc(agent.h.kernelInstall), "", "/api/v1/kernel/install",
			map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": version})
		return result.Code == 0
	}
	latest.Store(`{"tag_name":"v314.03"}`)
	if !install("") {
		t.Fatal("empty version should install latest")
	}
	latest.Store(`{"tag_name":"v314.04"}`)
	if !install("latest") {
		t.Fatal("could not update to latest")
	}
	for _, body := range []string{`{"tag_name":"v315.00","prerelease":true}`, `{"tag_name":"v314.4"}`, `{"tag_name":"314.04"}`, ""} {
		latest.Store(body)
		if install("latest") {
			t.Fatalf("accepted invalid latest release %q", body)
		}
	}
	before := lookups.Load()
	for _, version := range []string{"313.89", "vv314.03", "314.03-beta"} {
		if install(version) {
			t.Fatalf("unexpectedly installed %q", version)
		}
	}
	selected, err := agent.h.repo.GetNodeKernelByType(1, kernel.TypeTsubasa)
	if err != nil || selected == nil || selected.Version != "314.04" {
		t.Fatalf("failed lookup changed selection: %+v, %v", selected, err)
	}
	if !install("v313.90") || lookups.Load() != before {
		t.Fatal("explicit rollback must work without GitHub API")
	}
	commands := agent.commandsOfType("KernelApply")
	if len(commands) != 3 {
		t.Fatalf("expected two upgrades and a rollback, got %d commands", len(commands))
	}
	for i, want := range []string{"314.03", "314.04", "313.90"} {
		var apply struct {
			Version  string
			Download struct{ URL, ChecksumURL string }
		}
		if err := json.Unmarshal(commands[i].Data, &apply); err != nil {
			t.Fatal(err)
		}
		if apply.Version != want || !strings.HasSuffix(apply.Download.URL, "/v"+want+"/tsubasa-"+want+"-linux-{ARCH}.tar.gz") ||
			(i != 0 && !strings.HasSuffix(apply.Download.ChecksumURL, "/v"+want+"/SHA256SUMS-"+want)) {
			t.Fatalf("unexpected download for %s: %+v", want, apply)
		}
	}
}

func TestTsubasaKernelListInboundCounts(t *testing.T) {
	h := newCleanupAgent(t).h
	k := seedChainKernel(t, h.repo, 1, kernel.TypeTsubasa)
	check := func(total, enabled int) {
		t.Helper()
		res := postJSON(t, http.HandlerFunc(h.kernelList), "", "/api/v1/kernel/list", nil)
		rows, ok := res.Data.([]any)
		if res.Code != 0 || !ok || len(rows) != 1 {
			t.Fatalf("kernel list: %+v", res)
		}
		row := rows[0].(map[string]any)
		if row["inboundCount"] != float64(total) || row["enabledInboundCount"] != float64(enabled) {
			t.Fatalf("want %d total, %d enabled, got %v", total, enabled, row)
		}
	}
	check(0, 0)
	in := model.NodeInbound{KernelID: k.ID, NodeID: k.NodeID, Protocol: kernel.ProtocolTsubasa, Port: 15300, Enabled: 1}
	if err := h.repo.CreateNodeInbound(&in); err != nil {
		t.Fatal(err)
	}
	check(1, 1)
	in.Enabled = 0
	if err := h.repo.SaveNodeInbound(&in); err != nil {
		t.Fatal(err)
	}
	check(1, 0)
}

func TestTsubasaPayload(t *testing.T) {
	agent := newCleanupAgent(t)
	h := agent.h
	install := postJSON(t, http.HandlerFunc(h.kernelInstall), "", "/api/v1/kernel/install",
		map[string]any{"nodeId": 1, "kernelType": "tsubasa", "version": "314.03"})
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
