package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"go-backend/internal/http/response"
	"go-backend/internal/kernel"
	"go-backend/internal/store/model"
	"go-backend/internal/ws"
)

func TestInboundFirewallLifecycle(t *testing.T) {
	agent := newCleanupAgentWithReply(t, func(cmd cleanupAgentCommand) ws.CommandResult {
		return ws.CommandResult{Success: cmd.Type != "KernelStatus"}
	})
	h := New(agent.h.repo, "test-jwt-secret")
	h.wsServer = agent.h.wsServer
	k := seedChainKernel(t, h.repo, 1, kernel.TypeXray)
	if err := h.repo.DB().Exec("UPDATE node SET version = 'v3.12.4' WHERE id = 1").Error; err != nil {
		t.Fatal(err)
	}
	post := func(fn http.HandlerFunc, body map[string]any) response.R {
		t.Helper()
		out := postJSON(t, fn, "", "/", body)
		if out.Code != 0 {
			t.Fatal(out.Msg)
		}
		return out
	}
	seen := 0
	var processHash string
	check := func(port int, listen string) string {
		t.Helper()
		commands := agent.commandsOfType("KernelApply")
		if len(commands) != seen+1 {
			t.Fatalf("expected one new apply, got %d", len(commands)-seen)
		}
		seen++
		var req struct {
			Hash, ProcessHash string
			Ports             []map[string]any
		}
		if err := json.Unmarshal(commands[seen-1].Data, &req); err != nil {
			t.Fatal(err)
		}
		if port == 0 {
			if len(req.Ports) != 0 {
				t.Fatalf("disabled/deleted inbound still present: %v", req.Ports)
			}
		} else {
			if len(req.Ports) != 1 || req.Ports[0]["port"] != float64(port) || req.Ports[0]["network"] != "tcp" {
				t.Fatalf("wrong listener: %v", req.Ports)
			}
			got, present := req.Ports[0]["firewallListen"]
			if present != (listen != "") || present && got != listen {
				t.Fatalf("expected firewall listen %q, got %v", listen, req.Ports)
			}
		}
		if req.Hash == "" {
			t.Fatal("empty config hash")
		}
		processHash = req.ProcessHash
		return req.Hash
	}
	body := map[string]any{"nodeId": 1, "kernelType": "xray", "name": "direct", "protocol": "vless",
		"security": map[string]any{"type": "none"},
		"port":     8443, "sharePort": 443, "enabled": false, "settings": map[string]any{"uuid": kernel.NewUUID()}}
	out := post(h.inboundCreate, body)
	data := out.Data.(map[string]any)
	if data["autoFirewall"] != true || !strings.Contains(out.Msg, "3.12.5") {
		t.Fatalf("default or upgrade warning missing: %v", out)
	}
	check(0, "")
	row := post(h.inboundList, nil).Data.([]any)[0].(map[string]any)
	if row["enabled"] != false || row["autoFirewall"] != true {
		t.Fatal("disabled creation lost its preference or activated the listener")
	}
	id := data["id"]
	post(h.inboundToggle, map[string]any{"id": id, "enabled": true})
	check(8443, "::")
	delete(body, "enabled")
	body["id"], body["port"], body["listen"] = id, 8444, "203.0.113.8"
	post(h.inboundUpdate, body)
	managed := check(8444, "203.0.113.8")
	if err := h.repo.DB().Exec("UPDATE node SET version = 'v3.12.5' WHERE id = 1").Error; err != nil {
		t.Fatal(err)
	}
	h.reconcileNodeKernels(k.NodeID)
	if check(8444, "203.0.113.8") != managed {
		t.Fatal("a reconnect must resend the same firewall rule after agent upgrade")
	}
	original := processHash
	body["autoFirewall"] = false
	post(h.inboundUpdate, body)
	unmanaged := check(8444, "")
	if original != unmanaged || processHash != "" {
		t.Fatal("firewall-only change should keep the process configuration")
	}
	if managed == unmanaged {
		t.Fatal("firewall opt-out did not change the config hash")
	}
	delete(body, "autoFirewall")
	post(h.inboundUpdate, body)
	if check(8444, "") != unmanaged {
		t.Fatal("absent autoFirewall changed an opted-out inbound")
	}
	body["autoFirewall"] = true
	if out := post(h.inboundUpdate, body); strings.Contains(out.Msg, "3.12.5") {
		t.Fatal("a current agent should not get an upgrade warning")
	}
	if check(8444, "203.0.113.8") != managed {
		t.Fatal("restoring the setting changed the hash")
	}
	delete(body, "autoFirewall")
	body["relayOnly"] = true
	post(h.inboundUpdate, body)
	if check(8444, "") != unmanaged {
		t.Fatal("relay-only inbound should use the original config hash")
	}
	body["relayOnly"] = false
	post(h.inboundUpdate, body)
	check(8444, "203.0.113.8")
	post(h.kernelControl, map[string]any{"id": k.ID, "action": "stop"})
	check(8444, "")
	post(h.kernelControl, map[string]any{"id": k.ID, "action": "start"})
	check(8444, "203.0.113.8")
	batch := map[string]any{"ids": []any{id}, "enabled": false}
	post(h.inboundBatchToggle, batch)
	check(0, "")
	batch["enabled"] = true
	post(h.inboundBatchToggle, batch)
	check(8444, "203.0.113.8")
	post(h.inboundBatchDelete, batch)
	check(0, "")

	delete(body, "id")
	body["listen"], body["autoFirewall"] = "127.0.0.1", true
	data = post(h.inboundCreate, body).Data.(map[string]any)
	if data["autoFirewall"] != false {
		t.Fatal("private create must not retain an implicit opt-in")
	}
	check(8444, "")
	body["listen"], body["id"] = "::", data["id"]
	delete(body, "autoFirewall")
	post(h.inboundUpdate, body)
	check(8444, "")
	post(h.inboundDelete, body)
	check(0, "")
}

func TestKernelFirewallListenerNetworks(t *testing.T) {
	h := newCleanupAgent(t).h
	kernels := map[string]*model.NodeKernel{}
	for i, tc := range []struct {
		kind    string
		in      kernel.Inbound
		network string
	}{
		{kernel.TypeXray, kernel.Inbound{Protocol: kernel.ProtocolShadowsocks}, "tcp,udp"},
		{kernel.TypeXray, kernel.Inbound{Protocol: kernel.ProtocolVLESS, Transport: kernel.Transport{Type: kernel.TransportXHTTP}, Security: kernel.Security{Type: kernel.SecurityTLS, SNI: "example.org", ALPN: []string{"h3"}}}, "udp"},
		{kernel.TypeXray, kernel.Inbound{Protocol: kernel.ProtocolVLESS, Transport: kernel.Transport{Type: kernel.TransportXHTTP}, Security: kernel.Security{Type: kernel.SecurityTLS, SNI: "example.org", ALPN: []string{"h2", "h3"}}}, "tcp"},
		{kernel.TypeSingbox, kernel.Inbound{Protocol: kernel.ProtocolHysteria2, Settings: kernel.Settings{PortHopping: "41000-41005"}}, "udp"},
		{kernel.TypeSingbox, kernel.Inbound{Protocol: kernel.ProtocolSnell, Settings: kernel.Settings{SnellVersion: 5}}, "tcp"},
		{kernel.TypeSnell, kernel.Inbound{Protocol: kernel.ProtocolSnell, Settings: kernel.Settings{SnellVersion: 5}}, "tcp,udp"},
		{kernel.TypeSnell, kernel.Inbound{Protocol: kernel.ProtocolSnell, Security: kernel.Security{Type: kernel.SecurityShadowTLS, SNI: "example.com"}, Settings: kernel.Settings{SnellVersion: 5, BackendPort: 45999}}, "tcp"},
		{kernel.TypeMieru, kernel.Inbound{Protocol: kernel.ProtocolMieru}, "tcp"},
		{kernel.TypeMieru, kernel.Inbound{Protocol: kernel.ProtocolMieru, Transport: kernel.Transport{Type: kernel.TransportUDP}}, "udp"},
		{kernel.TypeTsubasa, kernel.Inbound{Protocol: kernel.ProtocolTsubasa, Settings: kernel.Settings{TsubasaUpstream: "127.0.0.1:51820"}}, "udp"},
		{kernel.TypeTsubasa, kernel.Inbound{Protocol: kernel.ProtocolTsubasa, Settings: kernel.Settings{TsubasaMode: "tun", TsubasaTunAddr: "10.90.5.1/24"}}, "udp"},
	} {
		k := kernels[tc.kind]
		if k == nil {
			k = seedChainKernel(t, h.repo, 1, tc.kind)
			kernels[tc.kind] = k
			if tc.kind == kernel.TypeTsubasa {
				k.Version = "314.03"
			} else if tc.kind == kernel.TypeSnell {
				k.Version = "5.0.1"
			}
		}
		tc.in.Port, tc.in.Listen = 8600+i, "0.0.0.0"
		row := seedChainInbound(t, h.repo, k, tc.kind, tc.in, 0)
		row.AutoFirewall, row.SharePort = 1, 9443
		if err := h.repo.SaveNodeInbound(row); err != nil {
			t.Fatal(err)
		}
		payload, _, err := h.buildKernelApplyPayload(k)
		if err != nil {
			t.Fatal(err)
		}
		ports := payload["ports"].([]map[string]any)
		port := ports[len(ports)-1]
		if port["inboundId"] != row.ID || port["firewallListen"] != "0.0.0.0" || port["port"] != tc.in.Port || port["network"] != tc.network {
			t.Fatalf("%s %s: wrong listener %v", tc.kind, tc.in.Protocol, port)
		}
		if tc.in.Protocol == kernel.ProtocolHysteria2 && (port["hopFrom"] != 41000 || port["hopTo"] != 41005) {
			t.Fatal("port hopping metadata missing")
		}
	}
}

func TestInboundFirewallEligibility(t *testing.T) {
	h := newCleanupAgent(t).h
	k := seedChainKernel(t, h.repo, 1, kernel.TypeXray)
	base := seedChainInbound(t, h.repo, k, "public", kernel.Inbound{Protocol: kernel.ProtocolVLESS, Port: 443}, 0)
	check := func(row model.NodeInbound, want string) {
		t.Helper()
		if err := h.repo.SaveNodeInbound(&row); err != nil {
			t.Fatal(err)
		}
		payload, _, err := h.buildKernelApplyPayload(k)
		if err != nil {
			t.Fatal(err)
		}
		port := payload["ports"].([]map[string]any)[0]
		got, ok := port["firewallListen"]
		if ok != (want != "") || ok && got != want {
			t.Fatalf("listen %q extra %q: want firewall listen %q, got %v", row.Listen, row.Extra, want, port)
		}
		if row.RelayWhitelist == 1 && len(port["allow"].([]string)) == 0 {
			t.Fatal("firewall exclusion lost the allowlist")
		}
	}
	check(*base, "")
	base.AutoFirewall = 1
	for listen, want := range map[string]string{
		"::": "::", "0.0.0.0": "0.0.0.0", "2001:db8::1": "2001:db8::1", "::ffff:203.0.113.8": "203.0.113.8",
		"localhost": "", "127.0.0.2": "", "::1": "", "::ffff:127.0.0.1": "", "10.0.0.1": "", "192.168.0.1": "",
		"172.16.0.1": "", "fd00::2": "", "169.254.0.1": "", "fe80::1": "", "fe80::1%eth0": "", "2001:db8::1%eth0": "",
		"224.0.0.1": "", "ff02::1": "", "0.1.2.3": "", "240.1.2.3": "", "100.64.0.1": "", "100.127.255.255": "",
	} {
		row := *base
		row.Listen = listen
		check(row, want)
	}
	for _, restrict := range []func(*model.NodeInbound){
		func(r *model.NodeInbound) { r.RelayOnly = 1 },
		func(r *model.NodeInbound) { r.RelayWhitelist = 1 },
		func(r *model.NodeInbound) { r.AcceptProxyProtocol = 1 },
		func(r *model.NodeInbound) { r.WhitelistExtra = "203.0.113.20" },
		func(r *model.NodeInbound) { r.MuxPort = 45999 },
	} {
		row := *base
		restrict(&row)
		check(row, "")
	}
	for _, extra := range []string{
		`{"listen":"127.0.0.1"}`, `{"Port":12345}`, `{"listen_port":8443}`, `{"portBindings":[]}`,
		`{"listenIPAddress":"::1"}`, `{"settings":{"auth":"noauth"}}`, `{"users":[]}`,
		`{"streamSettings":{"rawSettings":{"acceptProxyProtocol":true}}}`,
		`{"streamSettings":{"tlsSettings":{"alpn":["h3"]}}}`, `{"streamSettings":{"security":"none"}}`,
		`{"streamSettings":{"network":"udp"}}`, `{"streamSettings":{"sockopt":{"acceptProxyProtocol":true}}}`,
	} {
		row := *base
		row.Extra = extra
		check(row, "")
	}
	base.Extra = `{"sniffing":{"enabled":false},"streamSettings":{"sockopt":{"tcpFastOpen":true}}}`
	check(*base, "::")
}

func TestMuxFirewallRequiresDedicatedPublicRoutes(t *testing.T) {
	h := newCleanupAgent(t).h
	k := seedChainKernel(t, h.repo, 1, kernel.TypeXray)
	mux := &model.NodePortMux{NodeID: 1, Port: 443, Listen: "::", Enabled: 1}
	apply := func(want bool) string {
		t.Helper()
		if err := h.repo.UpsertNodePortMux(mux); err != nil {
			t.Fatal(err)
		}
		payload, hash, _, err := h.buildNodePortMuxPayload(1)
		if err != nil {
			t.Fatal(err)
		}
		flag, present := payload["autoFirewall"]
		if present != want || present && flag != true {
			t.Fatalf("expected mux autoFirewall %v, got %v", want, payload)
		}
		return hash
	}
	apply(false)
	route := func(sni string, backend, auto int) *model.NodeInbound {
		t.Helper()
		row := seedChainInbound(t, h.repo, k, sni, kernel.Inbound{Protocol: kernel.ProtocolVLESS, Port: 443,
			Security: kernel.Security{Type: kernel.SecurityReality, SNI: sni}}, 0)
		row.MuxPort, row.AutoFirewall = backend, auto
		if err := h.repo.SaveNodeInbound(row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	managed := route("first.example.com", 45443, 1)
	first := apply(true)
	kernelPayload, _, err := h.buildKernelApplyPayload(k)
	if err != nil {
		t.Fatal(err)
	}
	backend := kernelPayload["ports"].([]map[string]any)[0]
	if _, ok := backend["firewallListen"]; ok || backend["port"] != managed.MuxPort {
		t.Fatalf("mux backend must stay private: %v", backend)
	}
	second := route("second.example.com", 45444, 0)
	mixed := apply(false)
	second.AutoFirewall = 1
	if err := h.repo.SaveNodeInbound(second); err != nil {
		t.Fatal(err)
	}
	if apply(true) == mixed {
		t.Fatal("mux hash did not follow the firewall setting")
	}
	second.RelayOnly = 1
	if err := h.repo.SaveNodeInbound(second); err != nil {
		t.Fatal(err)
	}
	apply(false)
	second.Enabled = 0
	if err := h.repo.SaveNodeInbound(second); err != nil {
		t.Fatal(err)
	}
	if apply(true) != first {
		t.Fatal("a disabled route changed the active mux config")
	}
	mux.Rules = `[{"sni":"web.example.com","target":"127.0.0.1:4433"}]`
	apply(false)
	mux.Rules, mux.FallbackTarget = "", "127.0.0.1:4433"
	apply(false)
	mux.FallbackTarget, mux.Listen = "", "192.168.0.1"
	apply(false)
	mux.Listen, mux.Enabled = "::", 0
	apply(false)
}
