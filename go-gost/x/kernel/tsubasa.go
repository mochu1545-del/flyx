package kernel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// AFK-in-RL/tsubasa internal/update/update.go, release signing key.
const tsubasaReleaseKey = "7tXwC482GPdghpxmsA3+QikhSb1YNlTJG3cONZZF/pc="

var tsubasaVersionPattern = regexp.MustCompile(`^[0-9]{3}\.[0-9]{2}$`)

const tsubasaTunBin = "tsubasa-tun"

var tsubasaHostPattern = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.?$`)

func validTsubasaUpstream(target string) bool {
	host, rawPort, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return false
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsUnspecified()
	}
	return !strings.HasPrefix(target, "[") && len(host) <= 254 && strings.Trim(host, "0123456789.") != "" && tsubasaHostPattern.MatchString(host)
}

func (r ApplyRequest) validateTsubasaProcesses() error {
	ports := make(map[string]Port, len(r.Ports))
	for _, port := range r.Ports {
		ports[fmt.Sprintf("tsubasa-%d", port.InboundID)] = port
	}
	if len(r.Processes) != len(r.Ports) || len(ports) != len(r.Ports) {
		return fmt.Errorf("Tsubasa 进程与入站端口不匹配")
	}
	devices := make(map[string]bool)
	for _, p := range r.Processes {
		if len(p.Env) != 1 || !tsubasaPSKPattern.MatchString(p.Env["TSUBASA_PASSWORD"]) {
			return fmt.Errorf("Tsubasa 进程环境变量非法")
		}
		a := p.Args
		var listen string
		switch p.Bin {
		case "":
			if len(a) != 7 || a[0] != "-listen" || a[2] != "-upstream" || !validTsubasaUpstream(a[3]) || a[4] != "-transport=udp" ||
				(a[5] != "-fec=true" && a[5] != "-fec=false") || a[6] != "-firewall=false" {
				return fmt.Errorf("Tsubasa 进程启动参数非法")
			}
			listen = a[1]
		case tsubasaTunBin:
			if r.Version < "314.03" {
				return fmt.Errorf("Yamabiko 网关需要 Tsubasa 314.03 或更高版本")
			}
			if len(a) != 15 || a[0] != "-mode" || a[1] != "server" || a[2] != "-listen" || a[4] != "-tun" || a[6] != "-tun-addr" ||
				!slices.Equal(a[8:], []string{"-gateway", "-streams", "-multi", "-fec", "-transport", "udp", "-firewall=false"}) {
				return fmt.Errorf("Tsubasa TUN 启动参数非法")
			}
			addr, err := parseTunAddr(a[7])
			if err != nil || a[5] != tunName(addr) || devices[a[5]] {
				return fmt.Errorf("Tsubasa TUN 网段或设备名不合法或重复")
			}
			devices[a[5]] = true
			listen = a[3]
		default:
			return fmt.Errorf("Tsubasa 进程程序非法")
		}
		port := ports[p.Name]
		ap, err := netip.ParseAddrPort(listen)
		if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 || int(ap.Port()) != port.Port ||
			(port.FirewallListen != "" && (port.Network != "udp" || port.FirewallListen != ap.Addr().Unmap().String())) {
			return fmt.Errorf("Tsubasa 监听地址与入站端口不匹配")
		}
		delete(ports, p.Name)
	}
	return nil
}

var tsubasa31403SHA256 = map[string]string{
	"amd64": "231b2512a50da41e0e3c6f26368c56453a38921fe8f68f9568b92ade9218e4a0",
	"arm64": "5d8a8c819e7cb91ed290dddc67f0c2467b49c99c3f8c47595374fd7d4e92a57d",
}

func (d *Download) validateTsubasa(version string) error {
	if !tsubasaVersionPattern.MatchString(version) || version < "313.90" {
		return fmt.Errorf("Tsubasa 仅支持 313.90 及以上的正式版本")
	}
	if d.BinName != "tsubasa-server" || d.Archive != "tar.gz" || len(d.ArchMap) == 0 || d.GitHub != nil {
		return fmt.Errorf("Tsubasa 必须使用官方服务端")
	}
	pinned := version == "314.03"
	for arch, mapped := range d.ArchMap {
		if (arch != "amd64" && arch != "arm64") || mapped != arch {
			return fmt.Errorf("Tsubasa 仅支持 amd64 和 arm64")
		}
		if pinned && (d.ChecksumURL != "" || d.SHA256[arch] != tsubasa31403SHA256[arch]) {
			return fmt.Errorf("Tsubasa 314.03 必须使用内置 SHA256 校验值")
		}
	}
	archive, err := url.Parse(d.URL)
	base, ok := strings.CutSuffix(d.URL, "/tsubasa-"+version+"-linux-{ARCH}.tar.gz")
	if err != nil || (archive.Scheme != "https" && archive.Scheme != "http") || archive.Hostname() == "" ||
		!ok || strings.ContainsAny(d.URL, "?#") {
		return fmt.Errorf("Tsubasa 下载地址与版本或架构不匹配")
	}
	if !pinned && (d.ChecksumURL != base+"/SHA256SUMS-"+version || len(d.SHA256) != 0) {
		return fmt.Errorf("Tsubasa 下载地址与签名校验文件不匹配")
	}
	return nil
}

func tsubasaChecksum(ctx context.Context, sumURL, filename string) (string, error) {
	var manifest, signature bytes.Buffer
	if err := fetch(ctx, sumURL, 64<<10, &manifest); err != nil {
		return "", fmt.Errorf("获取 Tsubasa 校验清单失败: %w", err)
	}
	if err := fetch(ctx, sumURL+".sig", 1024, &signature); err != nil {
		return "", fmt.Errorf("获取 Tsubasa 签名失败: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(tsubasaReleaseKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return "", fmt.Errorf("Tsubasa 内置公钥无效")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature.String()))
	if err != nil || !ed25519.Verify(key, manifest.Bytes(), sig) {
		return "", fmt.Errorf("Tsubasa 校验清单签名无效")
	}
	for line := range strings.SplitSeq(manifest.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == filename &&
			len(fields[0]) == 64 && sha256HexPattern.MatchString(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("Tsubasa 签名清单中没有 %s 的 SHA256", filename)
}
