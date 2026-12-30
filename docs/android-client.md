# Android 客户端总体设计（API 36+ & HarmonyOS 7.0+ 卓易通兼容）

**关联决策：** [`docs/adr/0010-android-client-architecture.md`](adr/0010-android-client-architecture.md)  
**移动端统一 UI 规范：** [`DESIGN_APP.md`](../DESIGN_APP.md)（Stitch 项目 `projects/13699528872484726557`，Design System `assets/9ce5e46ef61d4d38b0c796cfec3897ae`，适用于 Android + iOS 及其他移动端，与仅限桌面的 [`DESIGN.md`](../DESIGN.md) 严格分离）  
**对标基线：** macOS 原生 `dodo-client` + `dodo-dns-stub` 核心能力全量复刻；移动端交互对标 **OpenVPN Connect (Android / iOS)**。

---

## 1. 目标、平台基线与作用域边界

### 1.1 核心目标
1. **核心协议与分流引擎 100% 同源复用**：直接编译复用工作区现有的 `dodo-core`、`dodo-transport`、`dodo-bridge`、`dodo-dns-stub`（库化）与 `dodo-client` 数据面，不以 Kotlin/Java 重写任何隧道协议或规则引擎。
2. **移动端原生交互与 UI 解耦**：不照搬桌面端 `DESIGN.md` 工作站多列表格布局；通过无头状态层 `DodoVpnRepository` 将 **Jetpack Compose** 视图层与底层 VPN 服务解耦，支撑类 **OpenVPN Connect** 的多 Profile 列表一键开关、`.dodo.yaml` 系统文件关联打开以及后续 **Stitch** 手机端定制界面接入。
3. **非 Root 标准沙盒零弹窗日常体验**：依托 Android 标准 `android.net.VpnService`，仅在首次连接时触发一次系统 VPN 授权弹窗，后续日常连接、断开、切网重连均无需系统弹窗或 Root 权限。

### 1.2 平台与构建基线

| 维度 | 锁定规格 | 说明 |
| --- | --- | --- |
| **应用包名** | `app.dodoplus` | 与 macOS `app.dodoplus.*` 命名空间对齐 |
| **Android SDK** | `minSdk = 36`（Android 16），`targetSdk = 36` | 直接使用现代 API（如原生 `VpnService.Builder.excludeRoute`），零历史低版本兼容分支 |
| **CPU ABI** | `arm64-v8a`、`x86_64` | **裁剪 32 位 `armeabi-v7a` / `x86`**；`arm64-v8a` 覆盖全部现代 Android 真机与鸿蒙卓易通，`x86_64` 用于模拟器与 CI 验收 |
| **ELF 页对齐** | `16 KB`（`-Wl,-z,max-page-size=16384`） | 满足 Android 16 16 KB 内核页强制要求（涵盖 `libdodo_mobile.so` 与 `aws-lc-rs` C/ASM 产物），AGP 以未压缩对齐方式打包 |
| **HarmonyOS 兼容** | **HarmonyOS 7.0+（通过卓易通 DroiTong）** | 100% 纯 AOSP API 实现（**零 GMS 依赖**），针对卓易通容器虚拟网络、DNS 与软件级 Keystore 做专项兼容 |

> **卓易通（DroiTong）网络作用域说明**：当 APK 运行于 HarmonyOS 7.0+ 卓易通容器环境内时，Android `VpnService` 捕获并分流的是**卓易通容器内所有已安装 Android 应用**的流量；宿主 HarmonyOS 原生 ArkTS 应用处于独立网络命名空间，不受容器内 `VpnService` 接管（后续若开发原生鸿蒙端，可直接复用 `crates/dodo-mobile` FFI 核心对接 `VpnExtensionAbility`）。

---

## 2. 能力复刻、机制替代与已确认裁剪清单

### 2.1 100% 无损复刻能力（与 macOS 共享同一套 Rust 实现）

- **双 HTTP 语义传输层**：HTTP/3 over QUIC（`quinn` + `h3` + 带序列保护与 6 ms 丢包冗余的 `h3-datagram`，含 `dodo/0` 自动回退与 24h 缓存）与 HTTP/2 over TLS 1.3 / TCP（`1` 条保留控制/DNS 连接 + `1–64` 条并行数据连接池，高 RTT 自动拓宽至 8 通道，单通道断连后台自动 `REPLACE` 修复）。
- **TLS 校验、认证与伪装**：`aws-lc-rs` 密码学后端、私有 CA / 公网 SAN 严格证书校验（`tls.mode=dev` 仅限回环）、Argon2id 账号密码 `AUTH`、会话令牌 `SESSION`、可插拔伪装策略（`noop`、`sni_hint`、`http_lookalike`、`chrome_quic_v1`）。
- **用户态 TCP 终止与 UDP NAT**：`smoltcp` `TcpRelay` + HTTP `CONNECT`（`/dodo/v1/tcp`）字节流拼接、旧版 `FlowMux` 兼容、IPv4 分片重组、`DirectUdp`（EIM/ADF 源端点映射、1024 端点 / 256 对端上限、120s 空闲回收）。
- **五元组分流与延迟 SNI 嗅探**：保留地址 → DNS/Fake-IP 域名身份 → `80`/`443` 端口无域名 TCP `2 KiB / 300 ms` `TLS ClientHello SNI` 延迟嗅探 → `IP-CIDR` → `GeoLite2-Country.mmdb` `GEOIP` → 模式默认（`规则` / `全局` / `直连`）；Clash 兼容 YAML 双向转换与预设模板（`绕过国内` / `全局代理`）。
- **有界容量协商与断线防泄漏（Holding Kill-Switch）**：`PING`/`PONG` `CAPACITY` v1/v2 协商、手动容量上限覆盖、绝不驱逐存活流、实时 `DatapathHealth` 指标；意外断连重连期间保持 TUN 存活进入 `Holding` 态（代理 TCP 回 RST、代理 UDP 丢弃、DNS 返回 `SERVFAIL` 故障关闭）。
- **出口感知 DNS、命中日志与网络诊断工具箱**：按规则选择直连或隧道上游 Hedged 解析、`AAAA`/`HTTPS`/`SVCB` 过滤（`NODATA` SOA）、可选 `198.18.0.0/15` Fake-IP、最近 100 条 DNS 命中记录与一键固定（`直连` / `隧道`）、隧道用户态 `测速`（`DebugIcmpProbe`）及 `PathTrace` / `Ping` / `DNS` 三合一探测工具。

### 2.2 Android 原生机制替代清单（能力等价，底层实现适配移动 OS）

| 领域 | macOS 原生实现 | Android 锁定方案 |
| --- | --- | --- |
| **进程与特权拓扑** | `dodo-ui` + `dodo-client` + root `dodo-helper` / `dodo-dns-stub` 四进程 + Unix Socket `SCM_RIGHTS` | **单进程嵌入式架构**：Activity UI 与 `DodoVpnService`（`foregroundServiceType="specialUse"`）同进程，通过 **UniFFI** 直接调用 `libdodo_mobile.so`（避免跨进程 Binder `1 MiB` 事务限制） |
| **TUN 帧格式** | `utun` 4 字节大端 BSD `AF_INET`/`AF_INET6` 头 | `TunDevice` 新增 **`TunFraming::RawL3`**，零头部偏移直接批量读写 `IFF_TUN \| IFF_NO_PI` 描述符 |
| **出站防环与直连绑定** | `-host <server>` 内核排除路由 + `IP_BOUND_IF` 绑定物理网卡 `ifindex` | 新增 **`SocketProtector` trait**，所有出站隧道与 DIRECT/DNS/探测 Socket 建连前统一回调 `VpnService.protect(fd)` |
| **DIRECT CIDR 内核旁路** | root `route add` 安装分拆默认路由与 bypass 网段 | 使用 API 36 原生 `VpnService.Builder.excludeRoute(IpPrefix)` 下发直连 CIDR，重加重叠 `TUNNEL`/`REJECT` 子网，并内置 **TUN 子网与 Fake-IP 防误排 / 防撞网段保护** |
| **已连接下切 `Mode::Off`（直连）** | 清空内核捕获路由并停止读 `utun`，后台保留会话 | **释放并关闭 `VpnService` TUN `fd`**（系统状态栏 VPN 钥匙消失，100% 原生内核直连、零后台转发耗电；切回 `规则`/`全局` 时即时重建 TUN） |
| **系统 DNS 接管** | `networksetup` 劫持至 `127.0.0.1` + root `:53` 守护进程 | `VpnService.Builder.addDnsServer(tun_peer_ip)` 引入 TUN，由 **`tun_pump` 进程内直接拦截 `<tun_peer_ip>:53`**（内嵌 `dodo-dns-stub` 库），对 `:853` 秒回 TCP RST |
| **多配置与凭据管理** | 单份活跃 `client.profile.yaml` + `0600` `credentials.json` | Android 壳层内置 **多 Profile 仓库（`ProfileStore`）** + **Android Keystore AES-GCM 凭据保险箱**（兼容卓易通软件级 Keystore） |

### 2.3 已确认裁剪清单（受限于 Android / 卓易通非 Root 沙盒）

| 编号 | 被裁剪的 macOS 特性 | 裁剪原因 | 锁定的替代或处理方案 |
| --- | --- | --- | --- |
| **C1** | **黑匣子诊断：root `tcpdump` 物理网卡抓包**（`dodo-helper::ObserveIcmp`） | 非 Root 应用无 `CAP_NET_RAW`，无法打开 `AF_PACKET` | 在 QUIC `UdpSocket` 上开启无需特权的 **`IP_RECVERR`（`MSG_ERRQUEUE`）**，由 `ObservedUdp` 直接从内核错误队列采集异步 ICMP Type 3（端口不可达、需分片及下一跳 MTU、管理拒绝）写入 `flight_recorder` |
| **C2** | **黑匣子诊断：宿主 Shell 网络命令集与 `helper::GetNetcfg`**（`scutil`、`arp -an`、`netstat`、`route get`、物理网关 `ping`） | Android SELinux 禁止普通应用读 ARP 表及部分内核网络接口状态 | 改为由 Kotlin 注入结构化 **`ConnectivityManager` 快照**（网络类型、`LinkProperties` 路由/DNS/MTU、Validated/CaptivePortal、Private DNS 状态、卓易通环境标记）、**`DodoVpnService` 生效路由与分应用快照**（替代 `GetNetcfg`）及 `/proc/self/status`；**保留**受 `protect(fd)` 保护的外部 `direct_tcp` 与 `tls_h2_ping` 对照探测及脱敏诊断包导出 |
| **C3** | **设置项「启动时清理系统 DNS 缓存」**（`flush_dns_on_start` UI 开关） | 普通应用无权刷全局 `netd`；且 Android 按每次 `VpnService.establish()` 分配全新独立空缓存 `netId` | **Android UI 裁剪隐藏该开关**；客户端每次建连/重连时默认自动清空自身内存 `dns_cache` 与 `dns_neg` |
| **C4** | **独立 CLI 二进制、公共 `/tmp` 控制套接字、750ms 文件 `mtime` 轮询与 `tls.mode: files` 外部证书裸路径** | Scoped Storage 沙盒隔离、无公共 `/tmp` | 裁剪 CLI、`/tmp` 套接字与 `mtime` 轮询（Debug 构建可选保留沙盒私有 `filesDir/debug-control.sock` 供 `adb` 验收）；要求使用 `dodo-server --issue-client-profile` 签发的 `tls.mode: inline` 单文件 `.dodo.yaml`（导入 `files` 模式时明确报错引导） |
| **C5** | **32 位 Android ABI 与扫码/远程订阅导入** | 现代 Android 16 / 卓易通全面 64 位化；含内联 CA 的 `.dodo.yaml`（1.5–3 KiB）不适合单张二维码且服务端无订阅接口 | 仅构建 `arm64-v8a` + `x86_64`；V1 导入渠道锁定为「系统点击 `.dodo.yaml` 直接打开 + 系统 Share 分享 + SAF 文件选择 + 剪贴板/文本粘贴」 |

### 2.4 Android V1 原生增强能力（桌面端无，确认纳入 V1）

1. **分应用代理 / 绕过（Per-App VPN）**：支持「全局应用（默认）」「绕过选中应用（`addDisallowedApplication`）」「仅代理选中应用（`addAllowedApplication`）」三种内核级零损耗应用过滤模式（注意：**绝不**将 `app.dodoplus` 自身加入 `addDisallowedApplication`，自身套接字统一由 `SocketProtector` 精细控制，确保隧道内 DNS/自检探测正常走 TUN）。
2. **下拉控制中心快捷磁贴（`DodoTileService`）与系统「始终开启的 VPN（Always-on VPN）」**：支持通知栏下拉一键连接/断开最近活跃 Profile，并响应系统设置开启 Always-on VPN 时的后台服务启动（在卓易通容器内无宿主磁贴时静默降级）。
3. **内置开箱即用 GeoIP 库**：APK `assets/GeoLite2-Country.mmdb` 内置默认国家库，首次启动释放至沙盒目录使 `GEOIP` 分流开箱即用，同时设置页支持用户手动导入新 `.mmdb` 覆盖更新。

---

## 3. 工作区与软件分层架构

### 3.1 目录布局

```text
dodo-plus/
├── crates/
│   ├── dodo-core/            # 新增 SocketProtector / TcpEgress::Protected；补齐 android cfg 与移动端容量封顶
│   ├── dodo-transport/       # dial_h2 接入 SocketProtector
│   ├── dodo-dns-stub/        # 拆分为 lib.rs (DNS 编解码/Zone/Fake-IP/NODATA) + main.rs
│   ├── dodo-bridge/          # 下沉共享 rules 双向转换与 diagnostics 脱敏拼装模块
│   ├── dodo-client/          # TunFraming::RawL3、PlatformTunProvider、tun_pump 内置虚拟 DNS、IP_RECVERR
│   ├── dodo-mobile/          # [新增] UniFFI cdylib (libdodo_mobile.so)：移动端引擎门面与平台回调桥接
│   └── ...                   # dodo-server / dodo-helper / dodo-ui / dodo-bench 保持零回归
├── android/                  # [新增] Gradle (Kotlin + Jetpack Compose) 原生工程 (app.dodoplus)
│   └── app/src/main/
│       ├── assets/GeoLite2-Country.mmdb
│       ├── java/app/dodoplus/
│       │   ├── ffi/          # uniffi-bindgen 自动生成的 Kotlin 绑定
│       │   ├── service/      # DodoVpnService, DodoTileService, UnderlyingNetworkMonitor, TunSubnetAllocator
│       │   ├── data/         # DodoVpnRepository, ProfileStore, KeystoreCredentialVault, PerAppConfigStore
│       │   └── ui/           # Stitch 移动端设计对应的 Jetpack Compose 视图层（类 OpenVPN Connect）
│       └── jniLibs/          # arm64-v8a / x86_64 16KB 对齐的 libdodo_mobile.so
└── scripts/
    └── build-android.sh      # [新增] cargo-ndk 交叉编译 + UniFFI 绑定生成 + Gradle 组装脚本
```

> **服务端构建隔离要求**：`Cargo.toml` 中将 `crates/dodo-mobile` 加入 `workspace.members`，但保持在 Linux 无 NDK 环境下默认 `cargo build --release -p dodo-server` 完全不受影响；同时 `crates/dodo-mobile` 的 `rlib`/单测目标支持在 macOS/Linux 宿主机直接执行 `cargo test -p dodo-mobile`。

### 3.2 模块交互与 UI 解耦架构

```mermaid
flowchart TD
    subgraph ComposeUI["Presentation Layer (Stitch 手机端设计 · 类 OpenVPN Connect)"]
        HOME["Profiles 列表 & 一键连接主屏 (含可折叠实时流量统计)"]
        IMPORT[".dodo.yaml 文件打开 / 分享 / 文本导入流"]
        RULES["移动端分流规则 & 分应用代理页"]
        LOGS["实时日志抽屉 · 脱敏诊断分享 · 工具箱 & DNS 命中"]
        SET["分组设置页 (传输协议 / 容量 / GeoIP / 常驻引导)"]
    end

    subgraph AndroidDomain["Android Headless Domain & Service Layer"]
        REPO["DodoVpnRepository (StateFlow + Suspending Intents)"]
        STORE["ProfileStore + KeystoreCredentialVault + PerAppConfigStore"]
        SVC["DodoVpnService (VpnService + specialUse Foreground Notification)"]
        TILE["DodoTileService (Quick Settings Tile)"]
        NETMON["UnderlyingNetworkMonitor (ConnectivityManager NOT_VPN)"]
        REPO --> STORE
        REPO <--> SVC
        TILE --> REPO
        NETMON --> SVC
    end

    subgraph RustMobile["Rust Mobile Core (crates/dodo-mobile -> libdodo_mobile.so)"]
        ENGINE["MobileEngine (UniFFI Object)"]
        VDNS["In-TUN Virtual DNS (tun_peer_ip:53 / :853 RST)"]
        CLIENT["dodo-client + dodo-transport + dodo-core + dodo-bridge"]
        ENGINE --> CLIENT
        CLIENT --> VDNS
    end

    HOME & IMPORT & RULES & LOGS & SET <-->|"仅依赖 StateFlow 与意图方法"| REPO
    REPO <-->|"UniFFI"| ENGINE
    SVC <-->|"EstablishTun / SocketProtector / NetworkSnapshot"| ENGINE
```

---

## 4. 核心数据面与 Rust Crates 改造规范

### 4.1 裸 L3 TUN 与内置虚拟 DNS 数据流

```mermaid
flowchart LR
    AppTraffic["容器/系统内 App & netd"] -->|"VpnService 路由捕获"| TunFd["Android TUN fd (RawL3)"]
    TunFd -->|"TunDevice (64 包非阻塞批读)"| Pump["tun_pump 分发器"]

    Pump -->|"dst == tun_peer_ip:53 (UDP/TCP)"| InDns["进程内 DNS 引擎 (Holding/AAAA NODATA/Fake-IP)"]
    Pump -->|"dst == tun_peer_ip:853 (自动 DoT)"| FastRst["立即回写 TCP RST (0ms 回退 :53)"]
    Pump -->|"普通 IPv4 报文"| Classify["五元组分类器 + 80/443 SNI 嗅探"]
    Pump -->|"IPv6 报文"| DropV6["静默丢弃 (F1 防泄漏)"]

    InDns -->|"DIRECT 域名"| DirectDns["protect(fd) UDP -> 物理网络 DNS / 223.5.5.5 兜底"]
    InDns -->|"TUNNEL 域名"| TunnelDns["隧道内 Hedged 公共 DNS (1.1.1.1 / 8.8.8.8)"]
    InDns -->|"写入域名->IP 身份 & DnsLog"| Classify
    InDns -->|"源地址 tun_peer_ip:53 封装回包"| TunFd

    Classify -->|"TUNNEL"| TunnelPath["smoltcp TcpRelay (CONNECT) / H3 Datagram / H2 Capsule"]
    Classify -->|"DIRECT"| DirectPath["TcpEgress::Protected / DirectUdp (protect(fd))"]
    Classify -->|"REJECT"| RejectPath["丢弃 / TCP RST"]

    TunnelPath -->|"protect(fd) QUIC UDP (含 IP_RECVERR) / H2 连接池"| RemoteServer["dodo-server"]
    DirectPath -->|"protect(fd)"| PhysicalNet["物理 Wi-Fi / 5G / 卓易通宿主网络"]
```

### 4.2 各 Rust Crate 具体接口改动

1. **`crates/dodo-core`**：
   - **新增 `SocketProtector`**：
     ```rust
     pub trait SocketProtector: Send + Sync {
         fn protect(&self, fd: std::os::fd::RawFd) -> std::io::Result<()>;
     }
     ```
   - **`TcpEgress` 扩展**：在 `TcpEgress::Unbound` 与 `TcpEgress::Bound { ifindex }` 旁新增 `TcpEgress::Protected(Arc<dyn SocketProtector>)`；`TcpRelay` 创建 `TcpSocket` 后、调用 `connect()` 前执行 `protector.protect(socket.as_raw_fd())?`。
   - **Android 系统资源与 `cfg` 适配**：
     - `fd_pressure.rs`、`capacity.rs`、`tcp_relay.rs`、`udp_nat.rs` 中凡适用 Linux 内核特性的条件编译统一扩展为 `#[cfg(any(target_os = "linux", target_os = "android"))]`（如 `/proc/self/fd`、`/proc/meminfo`、`TCP_KEEPIDLE`）。
     - `dodo-mobile` 初始化时调用 `setrlimit(RLIMIT_NOFILE)` 将软上限提升至硬上限。
     - `capacity.rs` 在 `target_os = "android"` 下对自动容量折算的物理内存输入施加 `1 GiB` 默认封顶（`memory_bytes.min(1024 * MIB)`，用户显式填写的手动容量配置仍按实际上限校验生效），避免大内存手机后台分配过大缓冲遭系统回收。

2. **`crates/dodo-transport`**：
   - `dial_h2` 增加可选 `protector: Option<&dyn SocketProtector>` 参数：使用 `tokio::net::TcpSocket` 创建套接字后先调用 `protector.protect(fd)` 再 `connect(peer).await`，覆盖 H2 主连接及连接池全部 `1–64` 条数据通道。

3. **`crates/dodo-dns-stub`**：
   - 将 DNS 报文解析、响应构造、静态/Fake-IP（`198.18.0.0/15`）`Zone`、`AAAA`/`HTTPS`/`SVCB` `NODATA`（含 RFC 2308 SOA）与噪音域名过滤抽入 `src/lib.rs`，保持桌面 `dodo-dns-stub` 二进制行为不变，同时供 `dodo-client` 直接链接调用。

4. **`crates/dodo-bridge`**：
   - 从 `dodo-ui` 下沉纯数据层模块 `rules`（`UiRule`、Clash YAML 双向转换、`draft_bypass_domestic` / `draft_global_proxy` 模板）与 `diagnostics_bundle`（诊断 Markdown 拼装与私钥/密码/Token 脱敏器）。

5. **`crates/dodo-client`**：
   - `tun_io.rs`：`TunDevice::new_with_framing(fd, TunFraming)`，其中 `TunFraming::RawL3` 省去 4 字节 AF 头读写偏移，保留 64 包 `TunBatch` 零异步取消丢包批处理。
   - `quic.rs` & `udp_evidence.rs`：QUIC `UdpSocket` 绑定后调用 `protector.protect(fd)`；在 Linux/Android 上设置 `setsockopt(fd, libc::SOL_IP, libc::IP_RECVERR, 1)`，当 `send`/`recv` 报错或周期采样时通过 `recvmsg(..., libc::MSG_ERRQUEUE)` 非阻塞读取 `sock_extended_err`，将 ICMP Type 3 `code`、下一跳 `ee_info`（MTU）及目标五元组写入 `flight_recorder`（事件类型 `icmp_error`，附 `source: "ip_recverr"`）。
   - `direct_udp.rs`、`lookup_a_direct` 与 `network_evidence.rs`（`tcp_probe` / `h2_probe`）：全部支持注入 `Arc<dyn SocketProtector>`。
   - `tun_pump.rs`：支持配置 `virtual_dns_ip: Option<Ipv4Addr>`。命中目的 `virtual_dns_ip:53` 的 UDP/TCP 流直接在内存执行策略校验（`Holding` 态一律回 `SERVFAIL`；`filter_aaaa` 回 `NODATA`）与出口感知解析，记录 `DeliveryHandle::remember` 与 `DnsLog` 后封装回写 TUN；命中目的 `virtual_dns_ip:853` 的 TCP SYN 直接构造 TCP RST 回写 TUN。
   - 抽象平台网络提供者 `PlatformAdapter`：在 Android 下替代 `helper_client`，负责向 Kotlin 请求建立/热替换/关闭 TUN `OwnedFd` 并读取 Kotlin 注入的外部网络与 VPN 路由证据快照。

---

## 5. Android 系统层与卓易通专项设计

### 5.1 动态防撞网段与 `VpnService.Builder` 路由编排
1. **TUN 子网防冲突分配（`TunSubnetAllocator`）**：
   - 默认选择 `10.8.0.0/30`（本端 `10.8.0.2/30`，虚拟 DNS 对端 `10.8.0.1`）。
   - 若检测到当前底层物理网络或卓易通容器虚拟网卡的 `LinkProperties` 地址/路由与 `10.8.0.0/16` 重叠，自动依序切换至不冲突的备选 `/30`（如 `172.31.255.0/30` → `100.64.255.0/30`），并将选定的 `tun_peer_ip` 同步传入 `VpnService.Builder.addDnsServer(tun_peer_ip)` 与 Rust `tun_pump`。
2. **原生 `excludeRoute` 与自身网段保护（关键防断网规则）**：
   - 调用 `addRoute("0.0.0.0", 0)` 建立默认捕获。
   - 遍历当前规则引擎的 `capture_direct_cidrs()`（例如默认包含 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`）：
     - 若某条直连 CIDR 覆盖了当前选定的 **TUN `/30` 子网**（含 `tun_peer_ip` 虚拟 DNS）或已启用的 **Fake-IP `198.18.0.0/15` 子网**，必须在排除前将该直连 CIDR 拆分为不含 TUN `/30` 与 Fake-IP 子网的子前缀（或显式 `addRoute(tun_subnet)` + `addRoute("198.18.0.0", 15)`），**严禁把虚拟 DNS 地址排除出 TUN**（否则会导致所有域名查询逃逸至物理网卡引发 `ERR_NAME_NOT_RESOLVED`）。
   - 对与直连绕过重叠的 `capture_exception_cidrs()`（更具体的 `TUNNEL` / `REJECT` 网段）调用 `addRoute` 重新捕获回 TUN。
   - **首次建立**。启用云同步且服务端支持云规则时，移动端认证后并行打开隧道并读取首份云规则。若首份快照在 1.5 秒内到达，在第一次 `Builder.establish()` 前合并路由，避免冷启动时先后建立两个 VPN 接口。超时后先用已有规则建立接口，在同一订阅上继续接收快照。
   - **运行中热更新**：用户在连接态修改了 `ip-cidr` 规则或分应用列表时，重新调用 `Builder.establish()` 获取新 TUN `fd` 并原子热替换进 `PumpSession`，随后关闭旧 `fd`。
3. **IPv6 防泄漏（对齐 F1）**：
   - 调用 `addAddress("fd00:d0d0::2", 126)` 与 `addRoute("::", 0)`，将所有本机 IPv6 报文导入 TUN 并由 `tun_pump` 安全丢弃。
4. **严格加密 Private DNS 检测**：
   - 检查底层网络 `LinkProperties.isPrivateDnsActive && linkProperties.privateDnsServerName != null`：若用户开启了系统级严格 DoT（绕过 `:53` 虚拟 DNS），在主界面展示非阻断告警提示（此时 `80`/`443` TCP 流量仍由 `sni_peek` 兜底按域名分流，同时引导用户切回系统默认的「自动」加密 DNS 以获得完整防污染与 DNS 命中统计）。

### 5.2 Wi-Fi ↔ 5G 秒级无缝切换与卓易通 DNS 兜底
1. **底层物理网络监听（`UnderlyingNetworkMonitor`）**：
   - 通过 `ConnectivityManager.registerNetworkCallback`（请求 `NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_NOT_VPN`）持续追踪真实承载网络。
2. **切换联动动作**：
   - 首次拿到物理网络即发布。后续在 250 ms 固定窗口内合并回调，保留最后一个可用的网络及其 DNS 和前缀。排除系统明确阻止本应用访问的网络，优先使用未暂停、已验证的承载。在窗口内切走又切回同一网络时，递增 `pathEpoch`，避免 StateFlow 合并后漏掉探活。
   - 调用 `VpnService.setUnderlyingNetworks(arrayOf(network))` 同步系统计费与连接状态。对 QUIC、H2、直连和解析器等外部套接字，先 `protect(fd)`，再通过副本调用 `Network.bindSocket()`。绑定失败、绑定期间换网或已知承载全部丢失时，本次拨号失败。仅在容器尚未提供物理网络时保留只调用 protect 的兼容路径。
   - 保留底层网络的首选 IPv4 DNS。自动识别到卓易通或手动启用兼容模式时，直连域名可错峰查询受 `protect(fd)` 保护的 `223.5.5.5:53` 和 `119.29.29.29:53`。隧道域名仍在隧道内解析。
   - 网络 ID、承载类型或底层 IPv4 前缀集合变化时，结束旧传输会话和转发任务，保持捕获并立即重拨。比较最终 TUN 地址、DNS、MTU、路由和 IPv6 策略，仅在实际计划变化时重建接口。分应用变更和手动重建仍强制生效。
   - 同一网络恢复验证或经历往返时，已连接会话异步探活，使用协商后的 HTTP Ping 或旧协议的 IP 回显，超时 1.5 秒。失败时清理旧转发流，进入 Holding 并重拨。在重连期间收到恢复事件会打断退避。仅 DNS 变化时刷新解析器，计费属性及 VPN 摘要变化保留原会话。
   - 旧 TCP 流下一次发包时，若已无归属且校验通过，客户端回复 RST，应用可立即新建连接。不会迁移原有 TCP 会话。

3. **在线恢复与对照测试**
   - Android 默认返回真实 IP。「设置 → DNS 与兼容性」可启用 Fake-IP，手动开启卓易通兼容模式时强制使用真实 IP。Fake-IP 的首批 UDP 包可等待解析最多 2 秒，每个地址最多 8 包，合计最多 64 包、128 KiB 和 32 个地址。超时或切换会话时丢弃，禁止把合成地址直接发出。
   - 「诊断 → 网络工具箱 → 刷新 DNS 与分流缓存」会记录刷新前的状态，清除 Dodo 的正负缓存和分流决策，重建后续查询所需的 DNS 流。VPN 会话和 TUN 保留。系统与其他应用的缓存不受影响。
   - 「QUIC 可靠 UDP」默认关闭。启用后从下次 QUIC 连接开始，隧道内 UDP 走可靠 IP 帧，便于与 H3 DATAGRAM 做对照。该设置不改变底层 QUIC 传输。

### 5.3 状态持久化、Keystore 凭据与多 Profile 生命周期
- **沙盒目录**：固定为 `context.noBackupFilesDir.resolve("dodo-plus")`（不参与系统云备份），内部存放当前引擎工作文件（`rules.yaml`、`prefs.json`、`GeoLite2-Country.mmdb`、`diagnostics/`）及多配置元数据目录 `profiles/`。
- **凭据加密（`KeystoreCredentialVault`）**：每个导入的 `.dodo.yaml` Profile 分配唯一 `UUID`；对应的用户名与密码经 Android Keystore 主密钥（`AES/GCM/NoPadding`，优先硬件 TEE，卓易通容器内自动回退软件级 Keystore，不强制要求 `StrongBox`）加密存储；切换活跃 Profile 时在内存解密注入 `MobileEngine`，且遵循桌面端安全不变量——当某个 Profile 的 `remote`、`sni` 或 CA 证书变更时自动清空已保存密码。
- **「重置全部数据」动作**：对应设置页危险区操作，先断开 VPN，再原子清空 `ProfileStore`、Keystore 密钥项、自定义 `rules.yaml` 与 `diagnostics/` 持久化历史，恢复初始内置 GeoIP 与默认规则。

---

## 6. 对接 Stitch 手机端 UI 的 `DodoVpnRepository` 状态契约

为配合后续在 **Stitch** 上按 **OpenVPN Connect** 风格独立设计移动端界面，Kotlin 业务层与 Compose UI 层之间仅通过以下响应式状态与意图契约通信：

- **只读状态流（`StateFlow`）**：
  - `profiles: StateFlow<List<ProfileSummary>>`（名称、服务端 `host:port`、用户名、是否已存密码、协议偏好、当前是否激活）
  - `connectionState: StateFlow<MobileConnState>`（`Disconnected`、`Connecting`、`Connected`、`Holding`、`Error(code, message)`）
  - `routingMode: StateFlow<RoutingMode>`（`Rule`、`Global`、`Off` — 其中 `Off` 在连接态下释放 TUN 走系统原生直连）
  - `liveStats: StateFlow<LiveTrafficStats>`（连接时长、累计上下行字节、最近 30s 上下行速率采样序列、最近一次隧道 `测速` 毫秒值、生效协议如 `HTTP/3` 或 `HTTP/2 (4 通道)`、折叠详情用的 `DatapathHealth`）
  - `networkBanner: StateFlow<NetworkAdvisory?>`（如「系统已开启严格加密 DNS，可能绕过分流 DNS」「FD 压力 ≥ 80%」等提示）
  - `rulesState: StateFlow<RulesUiState>`（结构化规则列表、Clash YAML 文本、编译校验反馈）
  - `perAppPolicy: StateFlow<PerAppPolicy>`（模式：`AllApps` / `BypassSelected` / `OnlySelected`，以及已安装应用勾选集合）
  - `dnsHits: StateFlow<DnsHitListState>`（最近 100 条命中、已固定规则数 `N/100`）
  - `logs: StateFlow<List<UiLogEntry>>`（实时核心日志流）
- **核心操作意图（Suspending Actions）**：
  - **Profile 与连接**：`importProfileFromUri(uri)`（承接文件打开 / 系统分享 / SAF 选择）、`importProfileFromText(name, yaml)`、`saveCredentials(profileId, user, pass)`、`toggleProfileConnection(profileId)`、`disconnect()`、`setRoutingMode(mode)`、`probeTunnelLatency()`
  - **规则与分应用**：`addRule(...)`、`deleteRule(index)`、`applyPreset(BypassDomestic | GlobalProxy)`、`applyRulesYaml(yaml)`、`updatePerAppPolicy(policy)`
  - **诊断与工具箱**：`runPathTrace(target)`、`runTunnelPing(target)`、`runDnsLookup(host)`、`pinDomain(suffix, outbound)`、`clearDnsHits()`、`exportDiagnosticBundle(): String`（供一键复制、SAF 保存 `.md` 或系统 `ACTION_SEND` 分享）
  - **设置与维护**：`updateTransportPrefs(mode, tcpChannels)`、`updateCapacityPrefs(capacity)`、`importGeoIpDatabase(uri)`、`resetAllData()`

---

## 7. 构建与三层自动化验证方案

1. **L1 宿主机无设备单测（无需 Android SDK / NDK）**：
   - `cargo test --workspace --locked` 覆盖 `TunFraming::RawL3`、`SocketProtector` 调用链断言、进程内 `<tun_peer_ip>:53` 虚拟 DNS 拦截与 `:853` RST、`Holding` 态 DNS `SERVFAIL`、`excludeRoute` 下的 TUN `/30` 与 Fake-IP 防误排拆分算法，以及下沉至 `dodo-bridge` 的规则转换与诊断脱敏单测。
2. **L2 Android NDK 交叉编译与 16 KB 对齐门禁（`./scripts/build-android.sh --verify-align`）**：
   - 使用仓库固定 Rust 工具链 + `cargo-ndk` + Android NDK r27+ 交叉编译 `aarch64-linux-android` 与 `x86_64-linux-android`。
   - 使用 `llvm-readelf -l libdodo_mobile.so` 自动断言所有 `LOAD` 段 `Align` 均为 `0x4000`（16 KB）。
   - 执行 `uniffi-bindgen` 生成 Kotlin 绑定并通过 `./gradlew assembleDebug testDebugUnitTest`。
3. **L3 Android 16 模拟器与 HarmonyOS 7.0+ 卓易通真机验收**：
   - 连接本地/远端 `dodo-server` 依次验收：`.dodo.yaml` 点击打开导入 → QUIC/H3 与多通道 H2/TLS-TCP 连通 → 国内直连 / 海外隧道 / 无 DNS 身份 `443` SNI 嗅探分流 → 分应用绕过 → 模拟断网进入 `Holding` 防泄漏与恢复自动重连 → 飞行模式/切网秒级恢复 → 导出脱敏诊断包校验无任何明文密钥或密码。
