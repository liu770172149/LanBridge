# LanBridge — 跨平台局域网桥接

[![build](https://github.com/liu770172149/LanBridge/actions/workflows/build.yml/badge.svg)](https://github.com/liu770172149/LanBridge/actions/workflows/build.yml)

把两台设备各自的局域网打通。选定其中一台作为**主控端**后，在另一台的浏览器里直接输入主控端的局域网 IP 就能访问主控端那边的任何设备——不需要改任何路由器，不需要公网 IP，不需要端口映射。

```
   A 机（主控端）                            B 机（接入端）
   局域网 192.168.41.5                      局域网 192.168.1.33
        │                                        │
        │  虚拟网卡 10.66.0.1                     │  虚拟网卡 10.66.0.2
        └─────────── IPv6 优先的 UDP 隧道 ────────┘
                    （打洞失败才退化到 IPv4）

   B 的浏览器输入 http://192.168.41.5  →  直接打开 A 局域网里的设备
```

---

## 一、它到底做了什么

三件事，缺一不可：

**1. 选路：优先 IPv6。** 两台机器都有公网 IPv6 时，中间没有任何 NAT，UDP 直连一次成型，延迟就是物理延迟（实测同城 15–25 ms）。只有在没有可用 IPv6 时，才退化到 IPv4 打洞。

> 本版本**不实现中继（TURN）**：两端都在对称型 NAT 后面时打不通，程序会明确报「无可用通路」而不是假装连上。目标场景是 IPv6 优先，v6 下没有 NAT 就不需要中继；真要中继，`internal/ice` 里预留了 `relay` 常量位置。

这不是"配置项开了就算"的假优先：候选地址的优先级在 RFC 8445 的 `priority = (typePref<<24) | (localPref<<8) | 255` 里被硬编码成 IPv6 恒大于 IPv4——

| 传输 | localPref | 说明 |
|---|---|---|
| IPv6 公网 | 40 | 无 NAT，首选 |
| IPv4 公网 | 20 | 需要打洞 |
| IPv4 内网 | 10 | 仅同网段可用 |
| IPv6 链路本地 | 5 | 需要 zone，几乎不可用 |

typePref 之上再叠一层（host=126 > srflx=100），所以"直连的 IPv6"永远压过"STUN 反射出来的 IPv4"。跨协议族的候选对在配对阶段就被直接丢弃——探测一个物理上不可能通的组合只是浪费对端的时间。

**2. 打洞：标准 ICE 连通性检查。** 双方各自把候选地址通过信令交换给对方，然后同时向所有候选对发 STUN Binding Request。谁先回包谁就通，选优先级最高的那对正式提名。每个候选地址一个独立 socket（同族共享端口）——这不是优化细节，是必要条件：如果所有探测从一个 wildcard socket 出去，内核会按路由选源地址，双栈多地址的机器上很容易选到对端根本没被告知的那个地址，打洞必然失败。

**3. 转发：一条 TUN 网卡 + 非对称路由。** 这是"浏览器输入 192.168.41.5 就能访问"的关键，也是最容易被误解的地方：

- **主控端 A** 建一条虚拟网卡，地址 `10.66.0.1/24`，并对自己局域网做 SNAT（Windows 用 WinNat，Linux 用 iptables MASQUERADE）。
- **接入端 B** 建一条虚拟网卡，地址 `10.66.0.2/24`，只做一件事：把 `192.168.41.0/24` 整段路由进隧道。

于是 B 上访问 `192.168.41.5` 的包：进隧道 → 从 A 的虚拟网卡出来 → 被 SNAT 成 A 自己的局域网地址 → 发给真实设备。回包沿原路返回。**B 自己的 `192.168.1.33` 全程不参与**，所以两台机器的局域网网段完全不需要相同，也不需要不冲突。

> 为什么不是双向路由（site-to-site）？因为那要求 A 的网关知道 `192.168.1.0/24` 在哪儿。SNAT 让这件事变成单向的，代价是 A 那边看不到 B 的真实源 IP——对一个"给 B 访问 A"的工具来说，这个取舍是对的。

---

## 二、安装

### Windows（A 或 B）

需要**管理员权限**——建虚拟网卡、改路由表、写 WinNat 规则都要它。

```powershell
# 以管理员身份打开 PowerShell，进到 dist 目录
.\install.ps1 -Role hub -Routes 192.168.41.0/24
```

脚本会：检查权限与 wintun.dll → 复制到 `C:\Program Files\LanBridge` → 写配置到 `C:\ProgramData\LanBridge\config.json` → 放行防火墙 47821/udp + 47821/tcp → 注册为自动启动的服务（崩溃自动重启）→ 启动。

如果还没决定哪台当主控端，可以装成"未选择"状态：

```powershell
.\install.ps1 -Role idle
```

装完服务就跑起来了，管理界面在 `http://127.0.0.1:8787`，进去选主控端还是接入端即可——选完页面会显示邀请串或要求填入对方的邀请串。这条路径不需要先知道谁是 A。

卸载：

```powershell
.\install.ps1 -Uninstall
```

### Docker（Linux 宿主机）

```sh
cd deploy/docker
docker build -t lanbridge:0.1.0 .

# 主控端
sudo ./run.sh hub 192.168.41.0/24

# 接入端
sudo ./run.sh spoke "http://[240e:b59::1]:47821" <密钥> <会话标识> 192.168.41.0/24
```

容器必须用 `--network host` + `--cap-add=NET_ADMIN` + `--device=/dev/net/tun`。这不是偷懒：桥接网络会把候选地址全变成 `172.17.x.x`，对端永远打不通；而没有 `NET_ADMIN` 就建不了网卡、改不了路由。LanBridge 本质上是个网络设备驱动，不是普通应用。

### 编译

零第三方依赖，`go.mod` 只有一行 module 声明。任何装了 Go 1.24+ 的机器上：

```sh
git clone https://github.com/liu770172149/LanBridge.git
cd LanBridge

go build -o lanbridge ./cmd/lanbridge

# 交叉编译
GOOS=linux GOARCH=amd64 go build -o lanbridge-linux-amd64 ./cmd/lanbridge
```

自检和冒烟测试（都不需要 root，也不需要建网卡）：

```sh
go build -o selftest ./cmd/selftest && ./selftest    # 20 项，含真实 ICE 回环收敛
sh scripts/smoke.sh ./lanbridge                      # 邀请串往返 + 两侧身份比对
```

Windows 上需要 `wintun.dll` 放在 exe 同目录（或 `deps/wintun/amd64/`），来自 [wintun.net](https://www.wintun.net/)，WireGuard 官方项目。仓库里不放这个二进制——它由上游维护、有独立许可证，版本要和驱动签名对齐。拉完代码跑一次：

```powershell
.\deploy\fetch-wintun.ps1
```

它会下载对应版本并放进 `deps/wintun/{amd64,arm64}/`。

---

## 三、用法

### 让 A 当主控端

```sh
# A 上
lanbridge init --role hub --routes 192.168.41.0/24
```

它会打印一个邀请串：

```
── 邀请串（在另一台设备上执行）─────────────────────────
  lanbridge join lb1_eyJ1IjoiaHR0cDovL1syNDBlOmI1OTo...

  或逐项填写:
    主控端地址 : http://[240e:b59:a95:2f00::18ab]:47821
    密钥       : 3f8a...（32 字节十六进制）
    会话标识   : DESKTOP-R7MVWFB-1a2b3c4d
    桥接网段   : 192.168.41.0/24
─────────────────────────────────────────────────────
```

### 让 B 接入

```sh
# B 上
lanbridge join lb1_eyJ1IjoiaHR0cDovL1syNDBlOmI1OTo...
```

或者打开 B 的管理界面 `http://127.0.0.1:8787`，选"这台接入对方"，把上面四项填进去，点"应用并重连"。

### 验证

B 上直接：

```
http://192.168.41.5
```

或者查配置：

```sh
lanbridge status          # 当前生效的配置 JSON
```

运行态（候选对、RTT、当前传输方式）在管理界面上看：`GET /api/status`。
管理界面默认只监听 `127.0.0.1:8787`，会显示候选地址列表、每个候选对的探测结果、以及**当前实际使用的传输方式**（`IPv6 · UDP` 还是 `IPv4 · UDP`）。

### 反过来：让 B 当主控端

两台设备都装好之后，在**任意一台**的管理界面上改角色就行——选"这台是主控端"并填对方的地址密钥，或者选"这台接入对方"。改完点"应用并重连"，节点会整体重建（虚拟地址、路由策略、信令方向都变，热改状态不安全，所以直接重建）。

在 UI 里把自己切成主控端之后，页面上会直接出现一段**邀请串**（带复制按钮）和当前信令端口，把它发给对方执行 `lanbridge join` 即可，不用回到命令行跑 `init`。邀请串是每次读状态时现算的，因为本机的 IPv6 地址可能随隐私扩展轮换，存下来会给出过期地址。

两条容易踩的规则：

- **切换角色会重新生成身份。** 从接入端改回主控端时，会丢弃原先从对方继承的密钥和会话标识，重新生成一对。旧邀请串随即失效，必须把新邀请串发给对方。反过来，已经是主控端、只是改配置（换网段、改 MTU），身份会保留，已发出去的邀请串继续有效。
- **`join` 的 `--config` 放哪都行。** `lanbridge join <串> --config x.json` 和 `lanbridge join --config x.json <串>` 等价。

---

## 四、排障

**`A required privilege is not held by the client`**
没提权。Windows 要管理员，Docker 要 `--cap-add=NET_ADMIN`。

**`创建虚拟网卡失败: wintun.dll not found`**
`wintun.dll` 没跟 exe 放一起。架构也要对：64 位系统用 `amd64/wintun.dll`，ARM 用 `arm64/`。

**隧道通了但打不开 `192.168.41.5`**
按顺序查：
1. A 的防火墙是否放行 ICMP/入站？B 试 `ping 10.66.0.1`，通了说明隧道本身没问题。
2. B 的路由表里有没有 `192.168.41.0/24 → 10.66.0.2`？（`route print` / `ip route`）
3. A 的 `RouteCIDRs` 填的是真实网段吗？填成 `192.168.0.0/16` 会把隧道口的包也卷进去。
4. 目标设备自己有没有开防火墙挡掉来自 A 的地址？

**一直是 `IPv4 · UDP`，明明有 IPv6**
- A 或 B 的 IPv6 是不是只有 `fe80::`（链路本地）？那不算公网可达。
- Windows 上隐私地址会 6 天轮换一次，会话中途换地址会导致候选失效——20 秒重发一次候选就是为了自愈，等一轮即可。
- 运营商 CPE 默认挡 IPv6 入站（很多光猫如此），此时 IPv6 探测必然失败，退化到 IPv4 是正确的行为。

**NAT 超时导致隧道"假死"**
不需要处理：15 秒一次的保活低于几乎所有家用路由器的 30 秒 UDP 超时，也低于 Linux 的 `nf_conntrack_udp_timeout=30`。

**MTU 相关：能 ping 通但大文件传不动**
隧道 MTU 默认 1420。如果路径 MTU 更小（某些 PPPoE / 运营商 v6 隧道），改成 1380 或 1280 再试。低于 1280 会被拒绝——那是 IPv6 的硬下限。

---

## 五、实现说明（给要改代码的人）

```
cmd/lanbridge/         CLI：run / init / install / join / status
cmd/selftest/          自检二进制（不需要管理员权限，见下）
internal/ice/          STUN(RFC5389 子集) + 候选收集 + 连通性检查 + 提名
internal/vpn/          帧封装（1 字节类型，无长度字段，无 ARQ）
internal/tun/          wintun(Windows) / /dev/net/tun(Linux)
internal/route/        网卡地址、路由、SNAT（WinNat / iptables）
internal/signal/       候选交换：HMAC-SHA256 签名的 HTTP 长轮询
internal/node/         编排：收集 → 信令 → 探测 → 建隧道
internal/web/          管理界面（只监听回环）
```

几个刻意的决定：

- **帧里没有长度字段**。UDP 天然分帧，2 字节前缀在 1400 MTU 上是 0.14% 的纯开销。
- **没有 ARQ**。隧道承载的是 IP 包，TCP 自己做重传，UDP 本来就期待丢包。在隧道层加重传会触发经典的 TCP-over-TCP meltdown。
- **没有 TURN**。理由见第一节：目标场景是 IPv6 优先，v6 下没有 NAT。对称型 NAT 两头夹击时宁可明确失败，也不要偷偷降级成中继——那会把一个 25 ms 的直连变成 200 ms 的绕路，而用户以为自己还在直连。
- **信令用 HTTP 长轮询而不是 WebSocket**。数据量极小（每次几百字节，20 秒一次），换来的是零依赖、能穿企业代理、故障时 `curl` 就能调。
- **管理界面默认只听 `127.0.0.1`**。它能改路由表，绝不能公网暴露。信令端口反过来必须对外开放——用 HMAC 而不是网络位置来鉴权。
- **虚拟网段用 `10.66.0.0/24`**。刻意避开 `192.168.x` / `172.16.x`，防止与用户的物理 LAN 撞车。
- **信令监听器按角色动态开关**。handler 每次请求现取 `n.HubSignal()`，因为每次换角色都会新建一个 `signal.Server`；如果在绑定时就把旧的捕获进去，接入端发来的候选会写进一个死对象，主控端看起来"已连接"却永远收不到对端地址。
- **进程生命周期跟着信号走，不跟着 `Run` 走**。UI 触发重启时旧 run loop 会正常返回，如果 `main` 跟着返回，监听器连同操作者正在用的那个页面一起消失，节点只能手动重启。

### 自检

```sh
go build -o selftest ./cmd/selftest && ./selftest
```

20 项检查：v6 优先级策略、跨族配对丢弃、帧编解码、MTU 边界（含超限拒收与边界刚好通过）、配置往返（含切换主控端重新生成身份）、邀请串往返（含粘贴噪声与损坏串）、信令交换（含错误密钥拒绝）、以及**两个真实 ICE agent 在回环上收敛并双向传数据**。全部不需要管理员权限——所以它能在任何环境里验证数据面，而不必先建出网卡。

其中 MTU 与帧格式的检查直接调用 `vpn.FrameOutbound` 本体，而不是在这里复述一遍算式——复述出来的断言只能证明复述写得对，抓不到被测函数里的错误。
