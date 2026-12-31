# 内核与协议

内核在服务器上运行代理协议或隧道。一台服务器可以同时安装多个内核，每个入站属于其中一个内核。

## 安装内核

**服务器** 页 → **内核** 标签 → **安装内核** → 选择服务器和内核。

| 内核 | 版本 | 下载与校验 |
|------|------|------------|
| Xray | 默认最新版，可指定 | GitHub Release，用官方校验文件校验 |
| sing-box | 默认最新版，可指定 | GitHub Release，用 Release 资产的 SHA256 校验 |
| Snell | 5.0.1（默认）/ 6.0.0（测试版）/ 4.1.1 | 只从官方 `dl.nssurge.com` 下载，使用内置的校验值；6.0.0 没有 armv7 版本 |
| Mieru (`mita`) | 默认最新版，可指定 | GitHub Release，按 Release 资产 SHA256 校验 |
| [Tsubasa](https://github.com/AFK-in-RL/tsubasa/releases) | 默认最新版（latest），可指定 | 从官方 GitHub Release 下载，按架构校验 SHA256。校验值来自内置摘要或作者签名的清单 |

内核按服务器以双列卡片分组显示，顶部提供运行状态统计、关键词搜索以及按内核类型 / 异常状态筛选。每行内核旁可直接一键查看深色终端日志或重启，点击内核行可进行启停、更换版本或卸载；服务器重启后内核会自动恢复运行。国内服务器下载慢见 [安装服务器 - 国内服务器安装慢](./agent.md#国内服务器安装慢)。

## 怎么选

| 想要 | 选 |
|------|----|
| 不用域名和证书、通用性最好 | Xray 或 sing-box 的 **VLESS + Reality + Vision** |
| 弱网、高延迟、丢包多的线路 | sing-box 的 **Hysteria2**（支持端口跳跃与 Salamander 混淆）或 **TUIC** |
| 抗量子加密（VLESS Encryption）、XHTTP | Xray |
| 经中转时让落地看到客户端真实 IP | Xray（PROXY protocol） |
| 自动申请证书（ACME）、NaïveProxy、AnyTLS、ShadowTLS | sing-box |
| 给 Surge 用 Snell | sing-box 内置 Snell，或 Snell 内核，区别见 [Snell 用哪个内核](#snell-用哪个内核) |
| 高抗审查加密传输（Mihomo / Clash 客户端） | **Mieru** 独立内核（TCP / UDP） |
| 在 Yamabiko 中导入链接或扫码，传输 TCP 和 UDP 流量 | [Tsubasa 的 Yamabiko (TUN) 模式](#用-yamabiko-连接) |
| 给已有 WireGuard 等 UDP 服务增加外层隧道 | [Tsubasa 的 UDP 转发模式](#tsubasa-udp-隧道)，客户端需运行 `tsubasa-client` |

## Tsubasa

**在 Yamabiko 中粘贴 `tsubasa://` 链接或扫码导入。** 如果 **分享** 显示 `tsubasa-client -listen …`，你打开的是 UDP 转发入站。这条命令供终端运行，无法导入 Yamabiko。

FLYX 3.12.2 的 Tsubasa 仅支持 UDP 转发。要用 Yamabiko，先将面板和对应节点 Agent 都[升级](./upgrade.md)到 3.12.3 或更高版本。升级不会改变已有入站。

要保留原服务，请另建 [Yamabiko 入站](#用-yamabiko-连接)。也可以在 **编辑** 中手动切换模式。切换后保存会默认生成新密码，原客户端配置随即失效。编辑同一模式时，密码留空会保留原密码。

::: warning 先更新服务器
先为服务器安装发行版提供的 [CVE-2026-157840 安全更新](https://nvd.nist.gov/vuln/detail/CVE-2026-157840)，并确认正在运行修复后的 Linux 内核。可查阅 [Ubuntu](https://ubuntu.com/security/CVE-2026-157840) 或 [Debian](https://security-tracker.debian.org/tracker/CVE-2026-157840) 的软件包状态。

有启用的 Tsubasa 入站时，Flyx Agent 会尝试在自己的 nftables 表里加入一条[临时缓解规则](https://www.openwall.com/lists/oss-security/2026/12/29/9)。它在 Agent 所在的网络命名空间内过滤发往本机的特定异常 ICMPv4 错误报文，覆盖本机其他端口。它不覆盖所有场景，也不能替代系统补丁。若缺少权限或 nftables，请查看内核日志。停用最后一个入站后，Agent 会移除该规则。
:::

在面板的 **服务器 → 内核 → 安装内核** 中选择 Linux amd64 或 arm64 节点和 **Tsubasa**。上游采用 [PolyForm Noncommercial 1.0.0 许可](https://github.com/AFK-in-RL/tsubasa/blob/v314.03/LICENSE)，商用需另行授权。

建议保留 **最新版（latest）**。面板在安装时查询最新稳定版并保存具体版本，重启不会自动升级。列表加载失败时，可选 **手动输入…** 并填写 `314.03`。

安装后没有启用的入站时，内核显示 **空闲**，启用入站后才启动。若显示 **已停止**，检查是否手动停用了内核。若显示 **异常**，打开内核的 **日志** 查看原因。

两种模式的公网入口都只需要 **UDP**。新建公开入站默认由 Agent [自动放行监听端口](./nodes.md#自动放行入站端口)。云安全组需单独放行，UDP 转发的内部目标端口无需对外开放。若使用端口映射，先将公网 UDP 端口转发到节点的监听端口，再在入站的 **高级设置** 中填写公网的 **客户端入口地址** 和 **客户端入口端口**。这两个字段只改变客户端连接地址。

### 用 Yamabiko 连接

先[更新服务器并安装 Tsubasa](#tsubasa)，内核版本需为 **314.03 或更高**。节点需有 IPv4 默认路由、`ip` 和 `sysctl`，以及 `iptables` 或 `nft`。Agent 需有 `CAP_NET_ADMIN` 权限，并能读写 `/dev/net/tun` 和 `/proc/sys/net/ipv4/ip_forward`。

使用 [Docker 安装的 Agent](./agent.md#用-docker-安装) 时，请在容器内核对这些条件。默认安装命令未映射 `/dev/net/tun`，仅更新镜像不会增加设备权限。也可用一键脚本直接在支持 TUN 的 Linux 节点上安装 Agent。

::: warning 启用前确认节点可以充当网关
`tsubasa-tun` 会创建虚拟网卡，临时开启 IPv4 转发并为隧道网段添加 NAT 规则。转发设置会影响同一网络命名空间内的其他服务。正常退出时程序会尝试恢复原设置。若进程被强制终止，或多个网关曾同时运行，停用后请核对 `net.ipv4.ip_forward` 和 NAT 规则。
:::

1. 在 **节点 → 入站 → 新建入站** 中选服务器和 **Tsubasa**，在 **模板** 中保留默认的 **Yamabiko (TUN)**。填好名称，端口可留空，无需填写 UDP 目标。
2. 点击 **创建并下发**。面板生成密码，节点检查网卡、已有路由和其他 TUN 入站后分配一个私有 IPv4 `/24` 网段。若提示冲突，检查节点的内网和 VPN 路由，或换一个节点。
3. 确认入站已启用，内核显示 **运行中**。若使用云安全组，请放行分配的 UDP 端口。打开入站的 **分享**，点击 **复制链接**。也可点击右侧的二维码图标。
4. 在 Yamabiko 的 **节点 → 快速导入节点** 粘贴完整的 `tsubasa://` 链接，点击 **导入**。部分版本的入口是 **服务器 → 通过链接添加**，首次运行时也可直接粘贴。支持扫码的客户端可使用面板上的 **二维码**。

二维码由浏览器在本地生成。链接和二维码都含有入站的共享密码。持有人可能访问节点能连通的内网，**只发给可信用户，勿公开截图**。要让旧链接失效，请点击入站的 **换密钥**，再让各设备重新导入。

节点运行 `tsubasa-tun`，启用 `-gateway -streams -multi -fec`。隧道内可传输 TCP 和 UDP，对外只监听 UDP。

**导入后连不上？** 检查 Yamabiko 的 **路径与会话 → 服务器端口**。选 **不限** 使用链接中的端口，手动指定的端口会覆盖它。可在节点上用 `ss -lunp` 核对实际监听的 UDP 端口。

### Tsubasa UDP 隧道

**UDP 转发** 只连接一个 UDP 服务，不创建 TUN 网卡，也不更改系统路由。此模式不提供 Yamabiko 链接或二维码。请先[更新服务器并安装 Tsubasa](#tsubasa)。

1. 在 **节点 → 入站 → 新建入站** 选择服务器和 **Tsubasa**，在 **模板** 中选择 **UDP 转发**，再填写名称。已有 UDP 服务可直接填写目标，例如 `127.0.0.1:51820` 或 `[::1]:51820`。展开 **高级设置** 可指定密码或关闭 FEC。编辑时留空会保留原目标和密码。
2. 点击 **创建并下发**。面板自动分配未填的入站端口和密码。目标留空时，节点选择一个当时空闲的本机 UDP 端口。请让 WireGuard 等服务监听 **参数** 中显示的 **UDP 目标**。FLYX 不保留这个端口，也不会自动创建目标服务。
3. 在客户端设备上安装同版本的 `tsubasa-client`。在入站 **参数** 中复制密码，给客户端进程设置环境变量 `TSUBASA_PASSWORD`。再点 **分享 → 复制命令**，在终端运行这条命令。下面的示例使用 `vpn.example.com` 作为服务器地址。

```sh
tsubasa-client -listen 127.0.0.1:15301 -server vpn.example.com:15300 -fec
```

将 WireGuard 客户端的 `Endpoint` 改成 `127.0.0.1:15301`。若 WireGuard 接管默认路由，先确保到 Tsubasa 服务器的连接仍走原网络，避免流量回环。面板默认开启前向纠错（FEC），可以减少丢包的影响，也会增加流量。两端设置要一致。更换密码后，更新客户端环境变量并重启客户端。

仅使用 UDP 转发时可回退到 313.90 起的兼容版本，但 313.90 和 313.91 缺少 [314.03 的安全修复](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.03)。建议优先使用最新稳定版。

## 协议支持

下表列出代理协议。[Tsubasa](#tsubasa) 的两种模式均不支持面板的代理订阅、分流或链式出站。

| 协议 | Xray | sing-box | Snell 内核 | Mieru 内核 |
|------|:----:|:--------:|:----------:|:----------:|
| VLESS（TCP / WS / gRPC，Reality / TLS） | ✓ | ✓ | | |
| VLESS + XHTTP | ✓ | | | |
| VLESS Encryption | ✓ | | | |
| VMess（TCP / WS / gRPC） | ✓ | ✓ | | |
| Trojan（TCP / WS / gRPC） | ✓ | ✓ | | |
| Shadowsocks / SS2022 | ✓ | ✓ | | |
| SS2022 + ShadowTLS | | ✓ | | |
| Hysteria2（端口跳跃 / Salamander 混淆） | | ✓ | | |
| TUIC v5 | | ✓ | | |
| AnyTLS | | ✓ | | |
| NaïveProxy | | ✓ | | |
| Snell / Snell + ShadowTLS | | ✓（1.14+） | ✓ | |
| Mieru（TCP / UDP） | | | | ✓ |
| WireGuard | ✓ | ✓ | | |
| SOCKS5 / HTTP 代理 | ✓ | ✓ | | |

## 功能差异

Tsubasa 按入站统计外层 UDP 流量，每个入站共用一份密码。下表比较其余四个内核。

| 功能 | Xray | sing-box | Snell 内核 | Mieru 内核 |
|------|:----:|:--------:|:----------:|:----------:|
| 自签证书 / 服务器上的证书文件 | ✓ | ✓ | — | — |
| 自动申请证书（ACME） | | ✓（1.14+） | — | — |
| 获取真实客户端 IP（PROXY protocol） | ✓ | | | |
| [分流与链式出站](./routing.md) | ✓ | ✓ | | |
| 作为别的入站的出站节点 | ✓ | ✓ | | |
| 订阅用户单独凭据 | ✓ | ✓ | | |
| 入站流量统计（nftables） | ✓ | ✓ | ✓ | ✓ |
| 443 端口 TCP SNI 复用 | ✓ | ✓ | ✓（ShadowTLS） | — |

- Xray 作出站时只能连接 VLESS / VMess / Trojan / Shadowsocks（不含插件和 ShadowTLS）/ SOCKS5 / HTTP 节点；要连 Hysteria2、TUIC、AnyTLS 等请用 sing-box
- 订阅用户单独凭据只对支持的协议有效：Xray 的传统 Shadowsocks 和 SS2022 AES-GCM 可以选择独立密码，Snell、Mieru 和 WireGuard 仍共用凭据，见 [凭据、到期与流量](./subscription-users.md)
- 用到 1.14 功能（ACME、内置 Snell、经 Snell 节点出站）的 sing-box 不能换回 1.14 以前的版本，面板会拒绝

## Snell 用哪个内核

Snell 有两种跑法：装独立的 **Snell 内核**（Surge 官方的 snell-server），或用 **sing-box 1.14 起内置的 Snell**。两者客户端写法一样，客户端可以用 Surge，或 sing-box 1.14 及以上（SFA / SFI / SFM）。

| | sing-box 内置 Snell | Snell 内核（snell-server） |
|--|---------------------|---------------------------|
| 程序 | sing-box 1.14 及以上 | Surge 官方 snell-server 5.0.1 / 6.0.0（测试版）/ 4.1.1，闭源 |
| 客户端版本 | v4、v5、v6 同时可用 | 看装的版本：5.x 接受 v4 / v5，6.0.0 只接受 v6 |
| Snell v6 | ✓（PSK 至少 12 位，可选流量整形） | ✓（装 6.0.0 测试版，可选流量整形） |
| v5 的 QUIC 代理模式 | 不支持，UDP 改走 TCP 转发 | ✓（5.x；v6 已取消这个模式） |
| ShadowTLS | sing-box 自己处理，不用额外程序和端口 | 另装 shadow-tls，占用一个本机后端端口 |
| 分流、链式出站 | ✓ | |
| 和其他协议共用一个内核 | ✓ | 只跑 Snell |
| 多用户（userkey） | 不支持，订阅用户共用 PSK | 不支持，订阅用户共用 PSK |

怎么选：

- 想要 **v6**、要 **分流 / 链式出站**，或者服务器上已经装了 sing-box：用 **sing-box 内置 Snell**
- 依赖 **v5 的 QUIC 代理模式**（UDP 走 QUIC），或者只想用 Surge 官方程序：用 **Snell 内核**
- 想用 Surge 官方的 v6：Snell 内核装 **6.0.0**。注意它是测试版，**只接受 v6 客户端**（v4 / v5 客户端连不上），同一台服务器不能再跑 v4 / v5 入站；需要同时给新老客户端用，就再开一个 sing-box 内置 Snell 入站，或保留 5.0.1

新建入站时两个内核都能选 **Snell** / **Snell + ShadowTLS** 模板，在 **Snell 版本** 里选客户端版本：

- sing-box 上选 v4 或 v5 时，跑的都是 sing-box 的 v5 服务端（没有 QUIC 模式的 v5 和 v4 协议相同）；选 v6 跑 v6 服务端
- v6 可以选 **流量整形**：默认，或 unshaped（不做整形，更快但更容易被识别）；客户端必须选同样的模式，订阅和分享会自动带上
- Snell 内核上，入站的版本要和服务器安装的 Snell 对得上：v4 入站用 4.x 或 5.x，v5 入站用 5.x，v6 入站用 6.0.0；对不上时保存入站或更换内核版本会被拒绝。服务器装的是 6.0.0 时，新建入站默认就是 v6

::: info 为什么不支持多用户
sing-box 的 Snell 开启多用户后，只带 PSK、不带 userkey 的客户端会被直接断开，现有链接都会失效。所以面板对 Snell 只用一个 PSK：订阅用户共用凭据，停用后订阅失效，但已经导入的配置仍能连接。
:::

### 客户端和出站

- Snell 没有通用分享链接，**分享** 里显示 Surge 配置行（v6 为 `version=6`）
- **订阅**：Surge 与 Clash / Mihomo 订阅都包含 Snell（含 v4–v6 与 ShadowTLS）；sing-box 订阅只给 1.14 及以上的客户端（面板按客户端上报的版本判断），旧客户端遇到 Snell 会整个配置加载失败，所以拿不到；Stash 与 Shadowrocket 仍只兼容旧版 Snell，不输出 v4–v6
- **作为出站节点**：Snell 入站（两种内核搭的都行）可以被 sing-box 1.14 及以上内核的入站选作 [链式出站或分流去向](./routing.md)；Xray 不能连接 Snell
