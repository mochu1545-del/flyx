package handler

import (
	"encoding/json"
	"net/netip"
	"strings"

	"go-backend/internal/store/model"
)

type firewallListener struct {
	Listen  string
	Port    int
	Network string
}

func publicFirewallIP(listen string) string {
	addr, err := netip.ParseAddr(listen)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return addr.String()
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return ""
	}
	if addr.Is4() {
		first := addr.As4()[0]
		if first == 0 || first >= 240 || cgnat.Contains(addr.AsSlice()) {
			return ""
		}
	}
	return addr.String()
}

func inboundFirewallListen(row model.NodeInbound) string {
	if isExternalInbound(&row) || row.SourceID != 0 || row.ImportedName != "" ||
		row.RelayOnly != 0 || row.AcceptProxyProtocol != 0 || row.RelayWhitelist != 0 ||
		strings.TrimSpace(row.WhitelistExtra) != "" || row.Port < 1 || row.Port > 65535 {
		return ""
	}
	if strings.TrimSpace(row.Extra) != "" {
		var extra map[string]interface{}
		if json.Unmarshal([]byte(row.Extra), &extra) != nil || overridesInboundListener(extra) {
			return ""
		}
	}
	return publicFirewallIP(row.Listen)
}

func overridesInboundListener(extra map[string]interface{}) bool {
	for key, value := range extra {
		switch strings.ToLower(strings.ReplaceAll(key, "_", "")) {
		case "listen", "listenport", "listenipaddress", "port", "portbindings", "protocol", "type",
			"network", "transport", "security", "alpn", "udp", "acceptproxyprotocol", "proxyprotocol", "proxyprotocolacceptnoheader",
			"users", "accounts", "clients", "auth", "password", "method", "psk", "peers", "fallbacks":
			return true
		case "settings", "streamsettings", "sockopt", "tcpsettings", "rawsettings", "tlssettings",
			"wssettings", "httpupgradesettings", "xhttpsettings", "splithttpsettings", "grpcsettings":
			section, ok := value.(map[string]interface{})
			if !ok || overridesInboundListener(section) {
				return true
			}
		}
	}
	return false
}
