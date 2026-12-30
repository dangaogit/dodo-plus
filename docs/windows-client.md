# Windows 客户端总体设计（Win32/D3D12 `oxiview` + Windows Service + Wintun + WFP）

**关联决策：** [`docs/adr/0011-windows-client-architecture.md`](adr/0011-windows-client-architecture.md)  
**桌面端统一 UI 规范：** [`DESIGN.md`](../DESIGN.md)（`crates/dodo-ui` 原生 `oxiview` **Linear Precision** 工作站界面，与 macOS 桌面端 100% 共享 `.oxi` 视图与 `theme.toml`，与移动端 [`DESIGN_APP.md`](../DESIGN_APP.md) 严格分离）  
**对标基线：** macOS 原生桌面端（`dodo-ui` + `dodo-client`）全量核心能力复刻，同时复用 Android `ADR 0010` 沉淀的 `TunFraming::RawL3`、`SocketProtector` 与内存态 In-TUN `VirtualDns`。

---

## 1. 目标、平台基线与核心选型总览

### 1.1 核心目标
1. **桌面 UI 与核心数据面 100% 纯 Rust 同源复用**：已集成 `oxiview 0.0.1-beta.2` 原生 Windows 后端（Win32 + `wgpu` D3D12，自动回退到 WARP/CPU），复用 [`crates/dodo-ui`](../crates/dodo-ui/src/lib.rs) 全部 6 个屏幕（`S1`–`S6b`）以及 `dodo-core` / `dodo-transport` / `dodo-bridge` / `dodo-client` 数据面。
2. **安装后日常零 UAC 弹窗且保持 UI 最小权限**：采用 `dodo-plus.exe`（普通交互用户态 GUI）+ `dodo-client.exe --service`（`LocalSystem` Windows Service）双进程架构，同时保留 `dodo-client.exe --console` 提权控制台模式用于开发调试与免服务便携运行。
3. **崩溃零残留与 Windows 特有网络陷阱彻底闭环**：不抢占宿主机 `127.0.0.1:53`（兼容 WSL2 / Hyper-V ICS / Docker），通过 **In-TUN `VirtualDns` + WFP `FWPM_SESSION_FLAG_DYNAMIC` 动态会话** 彻底封堵 Windows SMHNR 多网卡并发 DNS 泄漏与 IPv6 旁路，确保服务即使被强杀或系统断电也绝不残留脏 DNS 或锁死物理网卡。

关闭桌面窗口时，`dodo-plus.exe` 隐藏到系统托盘并继续运行，当前隧道由 `DodoPlusService` 维持。再次启动会唤醒已有窗口。UI 单实例与服务端的 `Global\DodoPlusServiceLock` 分开管理。

### 1.2 平台与构建基线

| 维度 | 锁定规格 | 说明 |
| --- | --- | --- |
| **系统版本** | **Windows 10 21H2+**（Build 19044+）与 **Windows 11** | 全面支持 Per-Monitor V2 DPI、Direct3D 12、现代 WFP 与 Wintun 0.14+ |
| **目标架构** | `x86_64-pc-windows-msvc`、`aarch64-pc-windows-msvc` | 64 位原生构建（拒绝 32 位 `i686`）；绑定对应架构的微软 WHQL 原版签名 `wintun.dll` |
| **系统 API 绑定** | `windows-sys`（零宏膨胀 C ABI）+ `windows-service` | 路由、DNS、WFP、凭据管理器均直接调 Win32 API，**严禁在运行期 spawn `netsh.exe` / `route.exe` 解析本地化文本** |
| **进程模型（P4）** | 双模双进程：`dodo-plus.exe`（User）+ `dodo-client.exe`（`--service` / `--console`） | 生产环境由 Windows Service 承载 Wintun 零拷贝数据面；开发/便携环境支持 `--console` 直接提权启动 |
| **控制面 IPC（I1）** | **Windows Named Pipe**（`\\.\pipe\dodo-plus-client`） | `tokio::net::windows::named_pipe` + 严格 SDDL/DACL + `FILE_FLAG_FIRST_PIPE_INSTANCE`，上层 `dodo_bridge::control` JSON-line 零改动 |

---

## 2. 机制映射清单（macOS / Android → Windows 锁定方案）

| 子系统 | macOS 实现（`ADR 0001`） | Android 实现（`ADR 0010`） | Windows 锁定方案（`ADR 0011`） |
| --- | --- | --- | --- |
| **特权拓扑（P4）** | `dodo-ui` + `dodo-client` + root `dodo-helper` + root `dodo-dns-stub`（4 进程，`SCM_RIGHTS` 传 fd） | 单进程 Activity + `VpnService` + UniFFI `libdodo_mobile.so` | **2 进程**：普通用户 `dodo-plus.exe` + `LocalSystem` `dodo-client.exe --service`（服务内直接读写 Wintun Ring Buffer，另支持 `--console`） |
| **控制面 IPC（I1）** | Unix Domain Socket `/tmp/dodo-plus-client.sock` | 进程内 Rust `EmbeddedClient` 方法调用 | **Named Pipe** `\\.\pipe\dodo-plus-client`（DACL 仅放行 `SYSTEM` / `Administrators` / `Authenticated Interactive Users`） |
| **TUN 驱动与帧格式（T1）** | 内核 `utun` + 4 字节 BSD AF 头 | `VpnService` `IFF_TUN` + `TunFraming::RawL3` | **官方 WHQL 签名 `wintun.dll`** Ring Buffer + 专用高优读取线程 + **`TunFraming::RawL3`**（64 包 `TunBatch`） |
| **Capture 路由（R1）** | `dodo-helper` 调 `/sbin/route` 写 `0/1`+`128/1` 与 bypass | `VpnService.Builder.addRoute` + `excludeRoute` | **Win32 IP Helper API**（`CreateUnicastIpAddressEntry` + `CreateIpForwardEntry2` 写 `0/1`+`128/1` 低 Metric 路由、Server `/32` 与 DIRECT `ip-cidr` 旁路） |
| **外发防环回（E1）** | `IP_BOUND_IF` 绑物理 `ifindex` | `SocketProtector` → `VpnService.protect(fd)` | **跨平台 `SocketProtector`** → `setsockopt(IPPROTO_IP, IP_UNICAST_IF, &ifindex.to_be())` + 物理源 IP `bind` + `NotifyIpInterfaceChange` 0ms 切网重连 |
| **DNS 与防泄漏（D1）** | `networksetup` 改 `127.0.0.1` + `:53` `dodo-dns-stub` | `addDnsServer(tun_peer_ip)` + In-TUN `VirtualDns` | Wintun DNS 指向虚拟网关 `10.8.0.1` + **内存态 In-TUN `VirtualDns`** + **WFP `DYNAMIC` 拦截非 Wintun 物理网卡 `:53` / `:853`**（彻底封堵 SMHNR，零 `:53` 端口占用） |
| **Holding Kill-Switch** | 保留 `utun` Capture + `tun_pump` 丢包/DNS fail-closed | 保留 `VpnService` TUN + `tun_pump` 丢包/DNS fail-closed | 保留 Wintun Capture + **共享同一 WFP `FWPM_SESSION_FLAG_DYNAMIC` 动态会话**（放行 `dodo-client.exe` / DHCP / ARP / Loopback，崩溃即内核自动回收） |
| **IPv6 防旁路泄漏** | 忽略/丢弃 `utun` IPv6 | 路由 `::/0` 进 TUN 丢弃 + `AAAA` `NODATA` | **WFP 动态规则阻断非 Loopback 全局 IPv6 外发** + Wintun `::/1` & `8000::/1` 黑洞路由 + `VirtualDns` `AAAA`/`HTTPS` `NODATA` |
| **单实例与清理** | `flock` + `.pid` + `cleanup-dodo-plus.sh` | Android `VpnService` 系统单实例抢占 | `Global\DodoPlusServiceLock` 命名互斥体 + Named Pipe `FIRST_PIPE_INSTANCE` + WFP 动态销毁 + 启动清理残留 Wintun Adapter 与 `MIB_IPPROTO_NETMGMT` 路由 |
| **凭据与配置持久化** | `~/.config/dodo-plus/` (`0600` `credentials.json`) | 沙盒 `ProfileStore` + Android Keystore | 机器配置存 `%ProgramData%\DodoPlus\`（严格 NTFS ACL）；账号密码存当前用户 **Windows Credential Manager**，连接时通过 Named Pipe 内存态注入 |
| **PMTU / 黑盒诊断** | root `tcpdump` (`ObserveIcmp`) + `scutil`/`netstat` | `IP_RECVERR` (`MSG_ERRQUEUE`) + `ConnectivityManager` | Winsock `SIO_UDP_CONNRESET` / `WSAEMSGSIZE` + IP Helper 接口/MTU/跃点数快照 + `IcmpSendEcho2Ex` + **WinINET 系统 HTTP 代理冲突检测**（零 Npcap 依赖） |

---

## 3. 进程拓扑与核心数据流架构

### 3.1 进程与权限边界拓扑（P4 + I1）

```mermaid
flowchart LR
    subgraph UserSession["交互登录用户会话 (Standard User · 无提权 · 支持正常文件拖拽)"]
        UI["dodo-plus.exe (crates/dodo-ui · oxiview Win32/D3D12)"]
        CRED["Windows Credential Manager (用户级 DPAPI 凭据库)"]
        UI <-->|"读写当前用户账号密码"| CRED
    end

    subgraph SystemSession["Session 0 特权服务 (LocalSystem · DodoPlusService / --console)"]
        PIPE["Named Pipe Server (\\\\.\\pipe\\dodo-plus-client · SDDL DACL)"]
        CLIENT["dodo-client Runtime (QUIC/H3 · H2 Pool · RuleEngine · TcpRelay)"]
        VDNS["In-TUN VirtualDns (10.8.0.1:53 & :853 RST)"]
        WTUN["Wintun Ring Session (wintun.dll · RawL3 64-pkt Batch)"]
        NET["WinNetManager (IP Helper Routes · WFP Dynamic Engine · NetChange Monitor)"]
        DATA["%ProgramData%\\DodoPlus\\ (rules.yaml · prefs.json · GeoLite2-Country.mmdb)"]

        PIPE <--> CLIENT
        CLIENT <--> VDNS
        CLIENT <--> WTUN
        CLIENT <--> NET
        CLIENT <--> DATA
    end

    UI <-->|"dodo_bridge::control JSON-line"| PIPE
```

### 3.2 Wintun + WFP + `VirtualDns` + `IP_UNICAST_IF` 数据面流向

```mermaid
flowchart TD
    App["Windows 应用 & svchost.exe (Dnscache)"]

    App -->|"SMHNR 并发物理网卡 :53/:853 或全局 IPv6"| WFPBlock["WFP Dynamic Filter 直接静默拦截 (防泄漏)"]
    App -->|"10.8.0.1:53 / :853 及业务 IPv4 (0/1 + 128/1)"| WintunRing["Wintun Shared-Memory Ring (RawL3)"]
    App -->|"命中静态 DIRECT ip-cidr 内核旁路路由"| PhysNic["物理网卡 (Wi-Fi / Ethernet)"]

    WintunRing -->|"专用高优读线程 (64 包 TunBatch)"| Pump["tun_pump 分发器"]

    Pump -->|"dst == 10.8.0.1:53 (UDP/TCP)"| VDns["进程内 VirtualDns (Holding SERVFAIL / AAAA NODATA / Fake-IP)"]
    Pump -->|"dst == 10.8.0.1:853"| FastRst["立即回写 TCP RST"]
    Pump -->|"业务 IPv4 报文"| Classify["五元组分类器 + 80/443 SNI Peek"]

    VDns -->|"DIRECT 域名查询"| DirectDns["SocketProtector (IP_UNICAST_IF) + WFP ALE_APP_ID 放行"]
    VDns -->|"TUNNEL 域名查询"| TunnelDns["隧道内 Hedged 公共 DNS"]

    Classify -->|"TUNNEL"| TunnelOut["QUIC UDP / H2 TCP Pool (SocketProtector IP_UNICAST_IF)"]
    Classify -->|"DIRECT"| DirectOut["TcpRelay / DirectUdp (SocketProtector IP_UNICAST_IF)"]
    Classify -->|"REJECT"| RejectOut["丢弃 / TCP RST"]

    DirectDns & TunnelOut & DirectOut --> PhysNic
```

---

## 4. 关键子系统工程规范与防坑不变量

### 4.1 Wintun 高吞吐 Ring Buffer 桥接（`T1`）
- **DLL 加载安全**：仅从 `dodo-client.exe` 所在安装目录绝对路径（`GetModuleFileNameW` 同目录）以 `LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` 加载官方原版 WHQL 签名 `wintun.dll`，**严禁**使用默认相对路径 `LoadLibraryW("wintun.dll")`（防止 DLL 劫持提权漏洞），并在加载前调用 `WinVerifyTrust` 校验有效签名。
- **异步桥接模型**：`WintunGetReadWaitEvent` 返回的是 Win32 Auto-Reset Event 而非 IOCP 文件句柄，不可放入 Unix `AsyncFd`。Windows 版 `TunBackend` 启动 **1 个独立 OS 读取线程**：
  - 当 Ring Buffer 非空时，循环调用 `WintunReceivePacket` 连续组装最多 `64` 个包写入复用 `TunBatch` 并立即 `WintunReleaseReceivePacket`（零系统调用批处理），通过有界通道送入 `tun_pump`；
  - 当 `WintunReceivePacket` 返回 `ERROR_NO_MORE_ITEMS` 时，调用 `WaitForMultipleObjects([read_wait_event, shutdown_event], FALSE, INFINITE)` 阻塞休眠，兼顾满载数 Gbps 吞吐与空闲 0% CPU 占用；
  - 下行写回直接在 `WintunAllocateSendPacket` 分配的环形内存切片上拷贝 L3 包并调用 `WintunSendPacket`。

### 4.2 TUN 子网防撞、路由编排与 `IP_UNICAST_IF` 字节序不变量（`R1` + `E1`）
1. **TUN `/30` 动态防撞与路由误排保护**：
   - 复用与 Android 对齐的子网选择逻辑：默认采用 `10.8.0.0/30`（本机 `10.8.0.2/30`，虚拟 DNS 对端 `10.8.0.1`）；若物理网卡已占用 `10.8.0.0/16`，自动回退至 `172.31.255.0/30` 或 `100.64.255.0/30`。
   - 下发 `capture_direct_cidrs` 内核旁路路由前，**必须确保当前选定的 TUN `/30` 子网（含 `10.8.0.1` 虚拟 DNS）以及 Fake-IP `198.18.0.0/15` 绝不被排除出 Wintun**（显式为 TUN `/30` 与 `198.18.0.0/15` 保留最高优先级在途捕获，并对重叠的 `capture_exception_cidrs` 重新指向 Wintun LUID）。
2. **`WindowsSocketProtector` 与 `IP_UNICAST_IF` 大端序硬约束**：
   - `GetBestRoute2`（过滤掉 Wintun 自身 `InterfaceLuid`）解析出当前物理承载网卡的 `InterfaceIndex`、本地源 IPv4 地址以及物理 DNS 服务器列表（写入 `system_dns`）。
   - 对所有外发 IPv4 `SOCKET` 执行：
     ```rust
     let net_ifindex: u32 = phys_ifindex.to_be(); // 关键：Windows IPv4 IP_UNICAST_IF 必须是网络字节序！
     setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, (&net_ifindex as *const u32).cast(), 4);
     ```
     并在需要时将未绑定源地址的套接字绑定到物理网卡的 IPv4 源地址，防止内核在捕获路由生效前误选 `10.8.0.2` 作为源 IP。
3. **物理网络切换 0ms 快速恢复**：
   - 通过 `NotifyIpInterfaceChange` 与 `NotifyIpForwardChange` 监听默认物理网卡切换（如笔记本插拔扩展坞、Wi-Fi 切换热点）。
   - 一旦物理 `InterfaceIndex` 或物理网关变更：原子更新 `WindowsSocketProtector` 中的活跃 `ifindex` 与物理上游 DNS，重同步物理网关上的静态旁路路由，并**立即触发 0ms `Holding` 路径探活/重连**（不等待 44 秒 `PATH_STALL_AFTER` 超时）。

### 4.3 WFP 动态防火墙规则集与 `Dnscache` (`svchost.exe`) 铁律（`D1` + Kill-Switch）
连接建立（含 `Holding` 重连态）期间，`dodo-client` 打开单个带 **`FWPM_SESSION_FLAG_DYNAMIC`** 标志的 WFP 引擎会话（挂载于独立私有 Sublayer `DodoPlusWfpSublayer`）：

| 优先级（权重从高到低） | WFP 层 | 匹配条件 | 动作 | 目的 |
| --- | --- | --- | --- | --- |
| **W1** | `ALE_AUTH_CONNECT_V4/V6` | `ALE_APP_ID == <dodo-client.exe 完整路径 Blob>` | `PERMIT` | 允许 `dodo-client.exe` 自身发出的 QUIC/H2 隧道、DIRECT 转发与直连上游 DNS 报文通行 |
| **W2** | `ALE_AUTH_CONNECT_V4/V6` | Loopback (`FWP_CONDITION_FLAG_IS_LOOPBACK`) | `PERMIT` | 保证本机回环 IPC / 本地开发服务不受影响 |
| **W3** | `ALE_AUTH_CONNECT_V4` | UDP 源端口 `68` ↔ 目的端口 `67`（DHCP） | `PERMIT` | 保证物理网卡在长连接与 `Holding` 期间正常续租 DHCP |
| **W4** | `ALE_AUTH_CONNECT_V4` | `LOCAL_INTERFACE_TYPE` / 接口 LUID == `Wintun LUID` 且目的为 `tun_peer_ip:53` | `PERMIT` | 放行系统 `Dnscache` 与本地应用发往 Wintun `VirtualDns` 的 DNS 查询 |
| **W5** | `ALE_AUTH_CONNECT_V4/V6` | 远端端口 `53`（UDP/TCP）或 `853`（TCP/UDP） | `BLOCK` | **封堵 SMHNR 物理网卡并发 DNS 与直连 DoT 泄漏** |
| **W6** | `ALE_AUTH_CONNECT_V6` | 其余非 Loopback 全局 IPv6 外发连接 | `BLOCK` | **封堵双栈网络下 IPv6 旁路直连泄漏** |

> **关键红线**：`W1` 仅允许匹配 `dodo-client.exe` 自身的 `FwpmGetAppIdFromFileName0` 标识，**绝对禁止放行 `C:\Windows\System32\svchost.exe`**！因为 Windows 应用调用 `getaddrinfo` 时均由 `svchost.exe (Dnscache)` 代发数据包——只有拦住 `svchost.exe` 在物理网卡上的 `:53` 并发请求（命中 `W5`），同时放行其在 Wintun 接口上的 `10.8.0.1:53` 请求（命中 `W4`），才能既不破坏系统域名解析又 100% 根除 SMHNR 泄漏。连接与断连时若 `flush_dns_on_start = true`，同步刷新系统 DNS 缓存（`DnsFlushResolverCache`）。

### 4.4 Named Pipe 安全控制面与 Session 0 凭据隔离（`P4` + `I1`）
1. **Named Pipe 防抢注与 ACL**：
   - 首个实例必须携带 `FILE_FLAG_FIRST_PIPE_INSTANCE` 创建 `\\.\pipe\dodo-plus-client`，防止低权限本地进程预先抢注同名管道劫持 UI 请求（包括密码下发）。
   - SDDL 安全描述符锁定为：`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`（仅 `SYSTEM` 与 `Administrators` 完全控制，当前机器**交互式登录用户 `IU`** 可读写，拒绝网络登录账户 `NU`、匿名账户与低完整性沙盒 AppContainer）。
2. **多用户凭据隔离**：
   - `%ProgramData%\DodoPlus\` 目录在服务安装/首次启动时收紧 NTFS ACL 为 `SYSTEM` + `Administrators` 完全控制（继承关闭），不在其中落盘明文账号密码。
   - `dodo-ui` 在 Windows 下将用户输入的 VPN 账号与密码保存在当前登录用户的 **Windows Credential Manager**（`CredWriteW` `CRED_TYPE_GENERIC`，Target 名按配置 ID 与远端指纹隔离，旧版单配置沿用原凭据标识，当 `remote`/`sni`/CA 变更时自动失效旧密码）；每次启动或点击连接时由 `dodo-ui` 读取并在内存通过 `ControlRequest::SetCredentials` 注入 `dodo-client`。

---

## 5. 各 Rust Crate 具体改造清单（实施蓝图）

1. **`crates/dodo-core`**：
   - `protect.rs`：定义跨平台套接字句柄别名 `NativeSocket`（`#[cfg(unix)] RawFd` / `#[cfg(windows)] RawSocket`）与 `AsNativeSocket` trait，使 `SocketProtector::protect(&self, sock: NativeSocket)` 同时支持 Unix/Android 与 Windows Winsock2；`raise_nofile_soft_limit()` 在 Windows 下编译为空操作返回成功。
   - `bind_device.rs` & `fd_pressure.rs` & `capacity.rs`：
     - `bind_ipv4_ifindex` 补齐 `#[cfg(windows)]` `setsockopt(..., IPPROTO_IP, IP_UNICAST_IF, &ifindex.to_be())` 实现；
     - `fd_pressure.rs` 在 Windows 下识别 `WSAEMFILE (10024)` / `WSAENOBUFS (10055)` 并通过 `GetProcessHandleCount` 采集句柄快照；
     - `capacity.rs` 在 Windows 下通过 `GlobalMemoryStatusEx` 读取物理内存用于自动容量测算。

2. **`crates/dodo-transport`**：
   - 将 `std::os::fd::AsRawFd` 替换为 `dodo_core::protect::AsNativeSocket`，使 `dial_h2` 在 Windows 下创建 `TcpSocket` 后、调用 `connect()` 前无感执行 `WindowsSocketProtector`。

3. **`crates/dodo-bridge`**：
   - `control.rs`：抽取平台无关的控制客户端连接抽象 `ControlStream`（Unix 下为 `UnixStream`，Windows 下为连接 `\\.\pipe\dodo-plus-client` 的 Named Pipe 客户端流），保持全部 `ControlRequest` / `ControlResponse` 与 `diagnostics_bundle` / `rules` 零平台分叉。
   - `lifecycle.rs`：Unix 保留 `flock` + `.pid`；Windows 实现 `Global\DodoPlusServiceLock`（或 `--console` 模式下的 `Local\DodoPlusClientLock`）Win32 Named Mutex `InstanceLock`。

4. **`crates/dodo-client`**：
   - `Cargo.toml`：将 `dodo-helper` 移入 `[target.'cfg(unix)'.dependencies]`，新增 `[target.'cfg(windows)'.dependencies]`（`windows-sys`、`windows-service`、`wintun` 或内建精简安全 FFI 封装）。
   - `tun_io.rs`：将 `TunDevice` 内部拆分为 `#[cfg(unix)] AsyncFd<OwnedFd>` 与 `#[cfg(windows)] WintunSessionBackend`（复用同一套 `TunBatch` 64 包结构与 `TunFraming::RawL3`）。
   - 新增 `src/win/` 模块簇（仅 `#[cfg(windows)]` 编译）：
     - `win/service.rs`：`DodoPlusService` SCM 服务控制处理器（支持 `Stop` / `Shutdown` 优雅断连并清理路由与 Wintun）及 `--install-service` / `--uninstall-service` / `--service` / `--console` CLI 入口；
     - `win/wintun_adapter.rs`：安全绝对路径签名校验加载 `wintun.dll`、清理同名残留 Adapter、建立 Ring Session；
     - `win/netcfg.rs`：IP Helper API 地址/路由编排、`GetBestRoute2` 物理出口探测、`NotifyIpInterfaceChange` 监听与 0ms `Holding` 切网回调；
     - `win/wfp.rs`：`FWPM_SESSION_FLAG_DYNAMIC` 动态子层与 `W1`–`W6` 过滤器生命周期封装；
     - `win/evidence.rs`：Winsock `SIO_UDP_CONNRESET` / `WSAEMSGSIZE` 错误采集、IP Helper 接口快照、`IcmpSendEcho2Ex` 探针与 WinINET 系统代理冲突检查（注入 `network_evidence::set_platform_network_snapshot`）。
   - `control_server.rs` & `persist.rs`：Windows 下监听 Named Pipe `\\.\pipe\dodo-plus-client`，并在 `--service` 模式下默认将持久化目录定位到 `%ProgramData%\DodoPlus\`。

5. **`crates/dodo-ui`**：
   - `client.rs` & `daemon.rs`：Windows 下默认连接 `\\.\pipe\dodo-plus-client`；`ClientSupervisor` 在服务已安装但未启动时请求启动服务，在未安装服务或便携开发环境下可回退通过 ShellExecute `runas` 提权安装服务或拉起 `dodo-client.exe --console`。
   - 通过 Windows Credential Manager 读写用户凭据。`dodo-plus.exe` 使用 Windows GUI 子系统，正常启动时无控制台窗口，`--headless` 模式完成渲染检查后直接退出。

---

## 6. Windows 出包与验证

### 6.1 默认桌面安装包（官方 `oxiview` 原生安装器）

在装有 MSVC 目标的 Windows 主机上运行（纯 Rust 工具链，无需额外第三方打包软件）：

```powershell
pwsh ./scripts/build-windows.ps1 -Arch both -Profile release -Installer
```

- **官方原生 Rust 安装包栈**：通过独立的 Windows 专用打包工作区 [`deploy/windows/installer/`](../deploy/windows/installer/Cargo.toml) 接入上游 `oxiview 0.0.1-beta.2` 官方分发包（`oxiview-bundler`、`oxiview-installer-core`、`oxiview-windows-installer`）与 [`deploy/windows/oxiview.toml`](../deploy/windows/oxiview.toml)（脱离主工作区依赖树，macOS / Linux / Android 零额外依赖；`dodo-setup` 采用纯 CPU 渲染并排除 `wgpu`，避免无独显机器 WARP 冷启动开销）。
- **构建产物**：将双架构 `dodo-client.exe`、`dodo-plus.exe` 和原版 WHQL 签名 `wintun.dll` 暂存到 `target/windows-dist/<arch>/`，并封装带 Ed25519 清单签名校验的 `target/windows-dist/DodoPlus-x86_64-Setup.exe`、`DodoPlus-x86_64-Portable.zip`、`.manifest.json`、`.manifest.sig` 与 `.sha256`（生产发布可通过 `-InstallerSigningKey` / `DODO_INSTALLER_SIGNING_KEY` 传入持久化私钥种子，并用递增的 `-InstallerRevision` 支持多槽位升级与 `--rollback` 回滚；指定 `-SignCertThumbprint` 时仅对自有二进制与最终 `Setup.exe` 做 Authenticode 签名，保留 `wintun.dll` 原厂签名）。仅服务暂存包使用 `-SkipUi`。
- **安装布局与生命周期**：`scope = "machine"` 安装至受保护的 `%ProgramFiles%\Oxiview Apps\app.dodoplus.client\stable\`（含 `Launcher.exe`、`Maintenance.exe`、`state\active.json` 及带 SHA-256 收据校验的不可变 `versions\<rev>-<digest>-<slot>\` 目录）。安装/升级/回滚/修复提交前后，`dodo-setup` 与 `dodo-maintenance` 自动保护 `%ProgramData%\DodoPlus\` ACL、按安装路径优雅退出托盘 `dodo-plus.exe`（不影响便携版副本），并在校验 `active.json` 签名与二进制哈希后注册或重启 `DodoPlusService`；静默安装使用 `DodoPlus-x86_64-Setup.exe --silent --accept-license`，静默卸载使用 `Maintenance.exe --uninstall --silent`（先停止托盘与移除 `DodoPlusService`，再原子清理版本文件、快捷方式与卸载注册表项）。
- **统一品牌图标**：macOS、Windows 与 Android 共用 `logo.png` 的垂耳小狗和加号标识。Windows 的 `dodo-plus.exe`、`dodo-client.exe`、`dodo-setup.exe` 与 `Launcher.exe` / `Maintenance.exe` 共用 `deploy/windows/AppIcon.ico` 并内嵌安装向导圆标。Android 通知与快捷磁贴使用单色 `drawable/dodo.xml`。

### 6.2 三层自动化验证门禁
1. **L1 跨平台编译与宿主机无设备单测**：
   - macOS / Linux 默认门禁：`cargo check --workspace --tests`、`cargo test --workspace`、`cargo run -p dodo-ui -- --headless` 保持 100% 绿灯，且 `cargo build --release -p dodo-server` 零额外依赖。
   - [Windows CI](../.github/workflows/windows-verify.yml) 运行 `cargo test --locked -p dodo-core -p dodo-transport -p dodo-bridge -p dodo-client -p dodo-ui` 及安装器工作区测试，断言 `dodo-setup` 依赖树不含 `wgpu`，构建双架构 release 产物，并通过 `oxiview-bundler` 生成与校验 `DodoPlus-x86_64-Setup.exe`（含 `--verify`、`--headless`、静默安装起服务、`Maintenance.exe --verify` 与 `Maintenance.exe --uninstall --silent` 完整闭环）。
   - 默认检查两个架构的 UI 子系统值为 `2`（GUI），且两款 EXE 的 PE 资源表含图标与图标组。在 x86_64 运行 `dodo-plus.exe --headless`，要求全部 `.oxi` 屏幕挂载、光栅化后退出码为 `0`。手动选择 `skip_ui` 时保留服务程序的图标检查。
2. **L2 Windows 服务与故障自愈测试**：
   - 自动验证 `--install-service` → 服务启动 → 普通用户权限连接 Named Pipe（验证低完整性 / 非交互进程被 DACL 拒绝）→ `taskkill /F /PID <service_pid>` 强杀服务后断言物理网卡 DNS / 互联网直连 0 毫秒立即恢复、WFP 过滤器 0 残留、服务重启后自动清理旧 Wintun 实例并恢复服务。
3. **L3 Windows 10 / 11 真机全链路验收**：
   - 检查高 DPI、中文 IME、文件对话框、剪贴板与主题切换。关闭窗口后确认托盘常驻、连接保持，再次启动应恢复原窗口且只有一个 UI 进程。核对安装器、快捷方式、托盘和已安装应用图标，并在托盘常驻时测试升级与卸载。
   - QUIC/H3 与多通道 H2/TLS-TCP 连通性 → `绕过国内` / `全局代理` / 无 DNS `443` SNI 嗅探分流 → 多网卡环境（Wi-Fi + 以太网 + WSL2 vEthernet）下抓包断言物理网卡 `0` 条 `:53`/`:853` SMHNR 泄漏与 `0` 条全局 IPv6 泄漏 → 断网进入 `Holding` 防漏包与恢复重连 → 拔网线切 Wi-Fi 秒级恢复 → 导出脱敏诊断包校验无任何密钥/密码泄漏。
