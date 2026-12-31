# 内核与协议

内核在服务器上运行代理协议或 UDP 隧道。一台服务器可以同时安装多个内核，每个入站属于其中一个内核。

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
| 给已有 WireGuard 等 UDP 服务增加外层隧道 | [Tsubasa](#tsubasa-udp-隧道)，客户端需运行 `tsubasa-client` |

## Tsubasa UDP 隧道

Tsubasa 把客户端的 UDP 数据转发到服务器可访问的一个 UDP 服务。你可以把已有的 WireGuard 服务作为目标。此模式不创建 TUN 网卡，也不更改系统路由。它不提供代理订阅、二维码、分流或链式出站。

::: warning 先更新服务器
先为服务器安装发行版提供的 [CVE-2026-157840 安全更新](https://nvd.nist.gov/vuln/detail/CVE-2026-157840)，并确认正在运行修复后的 Linux 内核。可查阅 [Ubuntu](https://ubuntu.com/security/CVE-2026-157840) 或 [Debian](https://security-tracker.debian.org/tracker/CVE-2026-157840) 的软件包状态。

有启用的 Tsubasa 入站时，Flyx Agent 会尝试在自己的 nftables 表里加入一条[临时缓解规则](https://www.openwall.com/lists/oss-security/2026/12/29/9)。它在 Agent 所在的网络命名空间内过滤发往本机的特定异常 ICMPv4 错误报文，覆盖本机其他端口。它不覆盖所有场景，也不能替代系统补丁。若缺少权限或 nftables，请查看内核日志。停用最后一个入站后，Agent 会移除该规则。
:::

1. 将面板和节点 Agent 都更新到支持 Tsubasa 的版本。确认节点运行 Linux amd64 或 arm64。上游采用 [PolyForm Noncommercial 1.0.0 许可](https://github.com/AFK-in-RL/tsubasa/blob/v314.03/LICENSE)，商用需另行授权。
2. 在 **服务器 → 内核 → 安装内核** 中选 **Tsubasa**，保留 **最新版（latest）**。面板在安装时查询最新稳定版并保存具体版本，重启不会自动升级。没有启用的入站时，服务保持停止状态。
3. 在 **节点 → 入站 → 新建入站** 选择同一台服务器和 **Tsubasa**。**端口、UDP 目标和密码都可以留空**。已有 UDP 服务可直接填实际目标，例如 `127.0.0.1:51820` 或 `[::1]:51820`。展开 **高级设置** 可指定密码或关闭 FEC。编辑时留空会保留原目标和密码。
4. 点击 **创建并下发**。面板自动分配未填的入站端口和密码。目标留空时，节点选择一个当时空闲的本机 UDP 端口。请让 WireGuard 等服务监听返回的地址，之后可在 **客户端** 中查看该地址。Flyx 不保留这个端口，也不会自动创建目标服务。
5. 在服务器防火墙和云安全组中放行对外的 **入站端口**，例如 `15300`。Flyx 禁用 Tsubasa 自带的防火墙管理，不自动开放或重定向其他 UDP 端口。
6. 在客户端设备上安装同版本的 `tsubasa-client`。打开入站的 **客户端**，为客户端进程设置环境变量 `TSUBASA_PASSWORD`，再运行面板给出的命令。下面的示例使用 `vpn.example.com` 作为服务器地址。

```sh
tsubasa-client -listen 127.0.0.1:15301 -server vpn.example.com:15300 -fec
```

将 WireGuard 客户端的 `Endpoint` 改成 `127.0.0.1:15301`。若 WireGuard 接管默认路由，先确保到 Tsubasa 服务器的连接仍走原网络，避免流量回环。面板默认开启前向纠错（FEC），可以减少丢包的影响，也会增加流量。两端设置要一致。更换密码后，更新客户端环境变量并重启客户端。

**选择版本**　列表加载失败时，可以选择 **手动输入…** 并填写 `314.03`。需要回退时可选择 313.90 起的兼容版本。建议优先使用最新版，313.90 和 313.91 缺少 [314.03 的安全修复](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.03)。

## 协议支持

下表列出代理协议。Tsubasa 只转发 UDP 数据，接入方式见 [Tsubasa UDP 隧道](#tsubasa-udp-隧道)。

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

Tsubasa 支持按入站统计 UDP 流量，每个入站共用一份密码。下表比较其余四个内核。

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
