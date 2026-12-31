package kernel

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const tsubasaRepo = "AFK-in-RL/tsubasa"
const tsubasaReleaseURL = "https://github.com/" + tsubasaRepo + "/releases/download/v{VERSION}/"

var tsubasaVersionPattern = regexp.MustCompile(`^[0-9]{3}\.[0-9]{2}$`)

var tsubasaDownload = &Download{
	URL:         tsubasaReleaseURL + "tsubasa-{VERSION}-linux-{ARCH}.tar.gz",
	ChecksumURL: tsubasaReleaseURL + "SHA256SUMS-{VERSION}",
	Archive:     "tar.gz",
	BinName:     "tsubasa-server",
	ArchMap:     map[string]string{"amd64": "amd64", "arm64": "arm64"},
	Pinned: map[string]map[string]string{
		"314.03": {
			"amd64": "231b2512a50da41e0e3c6f26368c56453a38921fe8f68f9568b92ade9218e4a0",
			"arm64": "5d8a8c819e7cb91ed290dddc67f0c2467b49c99c3f8c47595374fd7d4e92a57d",
		},
	},
	Mirrorable: true,
}

var tsubasaPSKPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

func (s Settings) TsubasaTUN() bool {
	return s.TsubasaMode == "tun"
}

func (s Settings) TsubasaUDP() bool {
	return s.TsubasaMode == "" || s.TsubasaMode == "udp"
}

func (s Settings) CheckTsubasaVersion(version string) error {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if s.TsubasaTUN() && (!tsubasaVersionPattern.MatchString(version) || version < "314.03") {
		return errors.New("Yamabiko (TUN) 需要 Tsubasa 314.03 及以上版本，请先在服务器的内核管理中升级 Tsubasa")
	}
	return nil
}

func tsubasaTunName(addr string) string {
	p, err := netip.ParsePrefix(addr)
	if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() != 24 || p.Addr().As4()[3] != 1 {
		return ""
	}
	ip := p.Addr().As4()
	return fmt.Sprintf("flyx%x", ip[:3])
}

func validateTsubasa(in Inbound) error {
	if in.Protocol != ProtocolTsubasa || in.Transport.Type != TransportUDP || in.Security.Type != SecurityNone {
		return errors.New("Tsubasa 仅支持原生 UDP 传输")
	}
	if in.routed() {
		return errors.New("Tsubasa 不支持链式出站或分流")
	}
	if len(in.Extra) != 0 || in.AcceptProxyProtocol || in.Settings.SSSubscriptionUsers || len(in.Users) != 0 {
		return errors.New("Tsubasa 不支持高级配置、PROXY protocol 或独立用户")
	}
	if !tsubasaPSKPattern.MatchString(in.Settings.Password) {
		return errors.New("Tsubasa PSK 只能包含字母、数字和 -_，长度 16-128")
	}
	if in.Settings.TsubasaTUN() {
		if tsubasaTunName(in.Settings.TsubasaTunAddr) == "" {
			return errors.New("Tsubasa TUN 地址必须为私有 IPv4 网段的首个地址，如 10.9.0.1/24")
		}
		return nil
	}
	if !in.Settings.TsubasaUDP() {
		return errors.New("Tsubasa 模式仅支持 udp 或 tun")
	}
	upstream := in.Settings.TsubasaUpstream
	host, rawPort, err := net.SplitHostPort(upstream)
	if err != nil || host == "" || (strings.HasPrefix(upstream, "[") && !strings.Contains(host, ":")) {
		return errors.New("Tsubasa 上游应为 主机:端口，IPv6 地址需用方括号包裹")
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return errors.New("Tsubasa 上游端口必须在 1-65535 之间")
	}
	ip := net.ParseIP(host)
	domain := strings.TrimSuffix(host, ".")
	if ip.IsUnspecified() || (ip == nil && (!validDomain(domain) || strings.Trim(domain, "0123456789.") == "")) {
		return errors.New("Tsubasa 上游必须是有效的 IP 或域名")
	}
	listen := net.ParseIP(in.Listen)
	localhost := strings.EqualFold(domain, "localhost")
	sameHost := listen.Equal(ip) || (listen.IsUnspecified() && (ip.IsLoopback() || localhost)) || (listen.IsLoopback() && localhost)
	if int(port) == in.Port && sameHost {
		return errors.New("Tsubasa 上游不能指向入站自身")
	}
	return nil
}

func renderTsubasa(inbounds []Inbound) (Rendered, error) {
	out := Rendered{Idle: len(inbounds) == 0}
	devices := make(map[string]bool)
	for _, in := range inbounds {
		if err := validateTsubasa(in); err != nil {
			return Rendered{}, fmt.Errorf("入站 %d: %w", in.ID, err)
		}
		listen := net.JoinHostPort(in.Listen, strconv.Itoa(in.Port))
		p := Process{
			Name: fmt.Sprintf("tsubasa-%d", in.ID),
			Env:  map[string]string{"TSUBASA_PASSWORD": in.Settings.Password},
		}
		if in.Settings.TsubasaTUN() {
			dev := tsubasaTunName(in.Settings.TsubasaTunAddr)
			if devices[dev] {
				return Rendered{}, fmt.Errorf("入站 %d 的 TUN 网段与其他入站冲突", in.ID)
			}
			devices[dev] = true
			p.Bin = "tsubasa-tun"
			p.Args = []string{
				"-mode", "server", "-listen", listen, "-tun", dev, "-tun-addr", in.Settings.TsubasaTunAddr,
				"-gateway", "-streams", "-multi", "-fec", "-transport", "udp", "-firewall=false",
			}
		} else {
			fec := in.Settings.TsubasaFEC == nil || *in.Settings.TsubasaFEC
			p.Args = []string{
				"-listen", listen,
				"-upstream", in.Settings.TsubasaUpstream,
				"-transport=udp", "-fec=" + strconv.FormatBool(fec), "-firewall=false",
			}
		}
		out.Processes = append(out.Processes, p)
	}
	return out, nil
}
