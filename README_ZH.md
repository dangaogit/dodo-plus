# Dodo Plus

[English](README.md) | **简体中文**

**纯 Rust 端到端实现的 HTTP/3（QUIC）与 HTTP/2（TLS-TCP）智能分流 VPN 平台，配备基于 [oxiview](https://github.com/oxiview/oxiview) 自绘引擎的 GPU 加速原生桌面界面——零 WebView、零 Electron、严格特权隔离。**

> **当前版本状态（`0.1.0` · 仅支持源码构建）**：项目暂未发布预编译二进制安装包，`dodo-server` 服务端与客户端各组件均需直接从源码编译，工作区固定使用 **Rust `1.100.1` 稳定版**（2024 Edition，由 [`rust-toolchain.toml`](rust-toolchain.toml) 自动接管）。当前代码库已完整交付 HTTP/3（QUIC）与多通道 HTTP/2（TLS 1.3 / TCP）双传输数据面、`Capture` + 用户态 `Delivery` 智能分流引擎、认证后动态云端分流规则同步、`Holding` 断线防泄漏保护（Kill-switch）、黑匣子故障诊断记录器、防断连 Linux `systemd` / Docker 服务端部署升级套件，以及 ✅ **macOS Connect Client**（基于 [`oxiview`](https://github.com/oxiview/oxiview) 的 `DodoPlus.app` 原生自绘桌面端与 `--headless` 无头渲染验证）和 ✅ **Android Connect Client**（支持 `Android 16+` 与 `HarmonyOS 7.0+` 卓易通兼容的 16 KB 对齐原生移动端 APK）。近期下一步计划为 **Windows Connect Client** 与 **iOS Connect Client**。

![Dodo Plus 原生 oxiview Linear Precision 桌面界面](docs/assets/ui-showcase.png)

立即体验基于 [`oxiview`](https://github.com/oxiview/oxiview) 构建的 **Linear Precision** 原生桌面界面（macOS 下启动 Metal GPU 硬件加速窗口，任意系统下均可通过 `--headless` 执行无窗口确定性 CPU 渲染校验）：

```sh
cargo run --release -p dodo-ui
cargo run --release -p dodo-ui -- --headless
```

[桌面端 UI 设计规范](DESIGN.md) · [移动端 UI 设计规范](DESIGN_APP.md) · [领域上下文](CONTEXT.md) · [架构决策与 ADR](docs/decisions.md) · [服务端部署文档](docs/deploy-server.md)

## 为什么选择 Dodo Plus？

- **双 HTTP 语义传输层**：默认采用 **HTTP/3 over QUIC**（`quinn` + `h3` + 带序列保护的 `h3-datagram`）实现低延迟多路复用隧道；在 UDP 受限或严重丢包的网络下，可显式切换至 **HTTP/2 over TLS 1.3 / TCP**（`tokio-rustls` + 连接池化 `h2`，支持 `1` 条控制/DNS 保留连接 + `1`–`64` 条并行数据通道）（[传输协议](docs/transport-protocol.md)）。
- **稳定的内核路由捕获 + 用户态精准分流**：仅在系统路由表安装少量稳定的默认拆分路由（`0.0.0.0/1`、`128.0.0.0/1`、服务器排除路由与 IPv6 防泄漏阻断路由）将流量捕获至 `utun`，随后在用户态综合 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`GEOIP` 与 `TLS ClientHello SNI` 将每条连接分发至 `TUNNEL`（隧道）、绑定物理网卡的 `DIRECT`（直连）或 `REJECT`（拒绝）——彻底告别脆弱的按域名铺设 `/32` 内核主机路由（[用户态分流](docs/userspace-delivery.md)）。
- **基于 `oxiview` 的纯 Rust GPU 自绘桌面 UI**：`crates/dodo-ui`（`dodo-plus` 二进制）100% 使用纯 Rust 基于 [`oxiview`](https://github.com/oxiview/oxiview) 框架编写（直接依赖 crates.io `oxiview`、声明式 `.oxi` 视图模块与编译期校验的 `theme.toml`）。所有文字排版、30 秒实时上下行矢量面积图、数据面压力仪表、虚拟列表与模态弹窗均由 GPU 原生自绘，静置 CPU 接近零，内置中英双语（`中文` / `EN`）实时切换、深浅双色主题及 OpenType `tnum` 等宽数字防抖显示（[UI 设计规范](DESIGN.md)）。
- **严格的三层特权隔离**：`dodo-ui` 桌面窗口与 `dodo-client` 隧道守护进程全程以普通用户无特权身份运行；仅极简的 `dodo-helper` 与 `:53` `dodo-dns-stub` 作为 root LaunchDaemon 运行，通过 Unix 域套接字 `SCM_RIGHTS` 传递 `utun` 文件描述符、校验调用方 UID，并在客户端异常退出时自动还原宿主 DNS 与路由表（[ADR 0001](docs/adr/0001-privilege-split.md)）。
- **有界资源协商与断线防泄漏保护**：客户端与服务端在 `PING`/`PONG` 握手阶段协商流槽数、队列深度、内存与文件描述符预算，突发连接绝不驱逐已建立的活动流（[数据面容量](docs/datapath-capacity.md)）；`Holding` 状态在传输意外中断重连期间保留 `utun` 捕获并对 DNS 执行故障关闭（Fail-closed），防止重连窗口期流量直连泄漏（[ADR 0007](docs/adr/0007-kill-switch.md)）。

## 当前核心能力

### 双 HTTP 语义传输层（HTTP/3 QUIC 与 HTTP/2 TLS-TCP）

- **客户端侧 TCP 终止与受保护数据报**：基于用户态 `smoltcp` 的 `TcpRelay` 在客户端本地终止隧道 TCP，并通过 HTTP `CONNECT`（H3 下为 `/dodo/v1/tcp`）直接拼接字节流，消除 TCP-over-TCP 双重拥塞退避（[ADR 0009](docs/adr/0009-client-terminated-tcp.md)）；UDP 流量采用带序列号、自动分片重组及丢包触发 6 ms 冗余副本的 HTTP/3 Datagram，或基于 HTTP/2 连接池的 IP Capsule 传输（[ADR 0008](docs/adr/0008-http-semantic-transport.md)）。
- **多通道 TCP 连接池与内核 BBR**：在 `tls_tcp` 模式下，单次认证会话可并发挂载 `1`–`64` 条物理 TLS/TCP 数据连接共享同一准入配额，并将 DNS/控制帧隔离在独立保留通道上；Linux 服务端在内核支持时自动为每条 H2 套接字启用 `bbr` 拥塞控制（[ADR 0006](docs/adr/0006-tcp-connection-group.md)）。
- **TLS 伪装、Argon2 认证与便携式 Profile**：支持私有 CA 或公网 SAN 证书严格校验、Argon2id 账号密码认证、机器会话令牌、可插拔 ClientHello ALPN/SNI 策略（`noop`、`sni_hint`、`http_lookalike`、`chrome_quic_v1`），以及类 OpenVPN `.ovpn` 的单文件 `.dodo.yaml` 客户端配置一键签发（[Profile 规范](docs/profiles.md) · [伪装策略](docs/camouflage.md)）。

### Capture + 用户态 Delivery 智能分流

- **兼容 Clash 语法的规则引擎、动态云端规则同步与 SNI 嗅探**：提供可视化规则表与带实时编译反馈的 YAML 编辑器，支持 Clash 规则语法双向互转、可选 MaxMind `GeoLite2-Country.mmdb` 国家库匹配、**认证后云端共享规则动态同步**（`sync-cloud: true|false`，服务端修改文件后通过 `--apply-cloud-rules` 离线校验并向在线客户端实时推送 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD` 与隧道安全隔离的 `IP-CIDR` 规则，全链路区分 `自定义` 与 `云端` 来源），以及缺少 DNS 身份时针对 `80`/`443` 端口的有界（`2 KiB / 300 ms`）TLS ClientHello SNI 延迟嗅探分流（[用户态分流](docs/userspace-delivery.md)）。
- **出口感知 DNS Stub、持久隧道 DNS 流与出站筛选**：桌面端 `dodo-dns-stub` 与移动端 TUN 内置虚拟 DNS 按域名策略通过持久复用的隧道 DNS 流转发查询（杜绝 DNS 污染泄漏并消除冷启动建流延迟），在 IPv4 捕获期间自动拦截 `AAAA`/`HTTPS`/`SVCB` 查询，可选启用 `198.18.0.0/15` Fake-IP 地址池，并在 UI 实时展示最近 100 条 DNS 命中记录，支持 `全部` / `仅隧道` / `仅直连` 快速筛选、来源标签识别与一键域名固定（[DNS Stub](docs/dns-stub.md) · [捕获路由](docs/global-routes.md)）。
- **黑匣子连接故障诊断**：默认开启有界内存环形缓冲与持久化故障窗口，持续记录 QUIC/UDP 包大小分桶、链路往返探测、系统路由快照与物理网卡 ICMP 差错报文（Linux/Android 支持 `IP_RECVERR`），支持从桌面端或移动端一键导出自动脱敏（隐藏私钥、密码与 Token）的完整诊断包（[客户端诊断](docs/client-diagnostics.md)）。

### 原生 `oxiview` 自绘桌面端、Android/鸿蒙移动端与特权隔离

- **声明式 `.oxi` 桌面视图与 Linear Precision 主题体系**：直接基于 crates.io [`oxiview`](https://crates.io/crates/oxiview)、`oxiview-macros` 与 `oxiview-style` 构建。6 个预编译 `.oxi` 视图模块（`shell`、`sidebar`、`status_screen`、`rules_screen`、`advanced_screen`、`settings_screen`）配合 `crates/dodo-ui/theme.toml` 实现编译期 `@role` 主题令牌校验、贝塞尔曲线绘制的 30 秒实时上下行吞吐图、数据面压力仪表盘，以及集成了 `链路追踪（PathTrace）`/`Ping`/`DNS` 的网络诊断工具箱（[桌面端 UI 规范](DESIGN.md)）。
- **Android 16+ 与 HarmonyOS 7.0+（卓易通）原生移动客户端**：采用 Kotlin + Jetpack Compose + 纯 AOSP 依赖（零 Google Play 服务）与进程内 `crates/dodo-mobile` UniFFI 构建（仅 64 位 `arm64-v8a` / `x86_64`，严格通过 16 KB 页对齐校验）。采用类 OpenVPN Connect 移动交互范式，支持多配置卡片一键切换、`.dodo.yaml` 文件/分享/剪贴板导入、Android Keystore AES-GCM 凭据加密（兼容卓易通软件级回退）、`VpnService` `RawL3` + `SocketProtector`、无冲突 `/30` TUN 内置虚拟 DNS、分应用代理及快捷磁贴/始终开启 VPN（[移动端 UI 规范](DESIGN_APP.md) · [Android 客户端架构](docs/android-client.md)）。
- **日常零弹窗特权生命周期**：在 macOS 上，`DodoPlus.app` 自动托管子进程 `dodo-client`，仅在**首次点击连接**时请求一次管理员密码将 `app.dodoplus.helper` 与 `app.dodoplus.dns-stub` 安装为系统 LaunchDaemon；此后日常连接、断开与重启应用均无需再次输入密码（[macOS LaunchDaemon](docs/macos-launchdaemon.md) · [Helper 协议](docs/helper-protocol.md)）。
- **无窗口确定性验证体系**：`dodo-plus --headless` 与 `dodo-plus --render <DIR>` 可在无显示服务器的 CI 环境中通过 `oxiview` 的 `HeadlessPlatform` + `vello_cpu` 软件光栅化后端离线挂载完整响应式 UI 树，校验深浅色全屏渲染并导出 PNG 快照。

## 工作区包与二进制结构

| 工作区包 | 构建产物 | 核心职责 |
| --- | --- | --- |
| `crates/dodo-core` | 库 + `hash_password` | YAML Profile 解析与配对校验、Argon2id 密码哈希、分流 `RuleEngine`、TLS/QUIC 配置、`smoltcp` `TcpRelay`、EIM/ADF `UdpNat`、IP Capsule 编解码与容量计算 |
| `crates/dodo-transport` | 库 | 统一的 HTTP/3（`quinn` + `h3` + `h3-datagram`）与 HTTP/2（`tokio-rustls` + 补丁版 [`vendor/h2`](vendor/h2/DODO-PATCH.md)）传输层抽象、TCP 连接池与链路保活探测 |
| `crates/dodo-bridge` | 库 | 跨进程 JSON-line 通信协议（`ControlRequest`/`ControlResponse`、`HelperRequest`/`HelperResponse`）与单实例 `flock`/pidfile 生命周期锁 |
| `crates/dodo-server` | 库 + `dodo-server` | 多客户端 QUIC/H3 与 TLS-TCP/H2 隧道服务端、会话注册表、Unix 管理套接字（`health`、`metrics`、`list`、`kick`）及 `--issue-client-profile` 签发工具 |
| `crates/dodo-client` | 库 + `dodo-client` | 普通用户态隧道守护进程、`utun` / `RawL3` 数据泵、五元组流分类器、云端规则实时订阅、`Holding` 断线保护、黑匣子诊断与控制服务 |
| `crates/dodo-mobile` | `cdylib` + `rlib` | UniFFI 移动端桥接层，在进程内嵌入 `dodo-client` 与 `dodo-dns-stub`，供 Android（`VpnService`、`SocketProtector`、路由规划）及后续 iOS（`NEPacketTunnelProvider`）复用 |
| `crates/dodo-helper` | 库 + `dodo-helper` | 特权 root 辅助守护进程：负责 macOS `utun` / Linux `/dev/net/tun` 创建、`SCM_RIGHTS` 描述符传递、捕获路由表维护与系统 DNS 劫持/恢复 |
| `crates/dodo-dns-stub` | `dodo-dns-stub` | 本地并发 UDP DNS Stub（LaunchDaemon `:53` 或开发态 `:15353`）、Fake-IP 地址池与按规则出口转发 |
| `crates/dodo-ui` | 库 + `dodo-plus` | 基于 [`oxiview`](https://github.com/oxiview/oxiview)（`.oxi` + Linear Precision `theme.toml`）的原生自绘桌面客户端，内置 `dodo-client` 进程托管及 `--headless` / `--render` 模式 |
| `crates/dodo-bench` | `dodo-bench` | 无特权 AF 帧格式 Unix socketpair 压测负载发生器，支持并发驱动 1,008 条 TCP 流与 4,096 条 UDP 流（[基准测试套件](scripts/bench/README.md)） |

## 从源码构建与搭建指南（Server + Client）

Dodo Plus 目前**仅支持从源码构建**（暂未提供预编译二进制下载或 Homebrew/apt 软件源）。下面面向新手完整演示如何从零编译、配置并连通一套 `dodo-server`（Linux 服务端）+ `DodoPlus.app` / `dodo-client`（客户端）。

### 第一步：安装前置依赖并克隆仓库

在准备编译的机器上安装 `git`、`openssl`、C 基础编译链（Debian/Ubuntu 安装 `build-essential`，AlmaLinux 安装 `gcc`，macOS 执行 `xcode-select --install`）以及 Rust 官方工具链管理器 [`rustup`](https://rustup.rs/)。进入项目目录后，`rustup` 会根据 [`rust-toolchain.toml`](rust-toolchain.toml) 自动下载并切换到 **Rust `1.100.1`**：

```sh
# 若尚未安装 Rust，先安装 rustup
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"

# 克隆仓库（在编译服务端的主机与本地客户端机器上分别执行）
git clone https://github.com/dangaogit/dodo-plus.git
cd dodo-plus

# 触发自动下载仓库锁定的 Rust 1.100.1 工具链并确认版本
rustc --version
```

### 第二步：60 秒本机无特权连通验证（可选）

在购买或登录远程服务器前，你可以先在本地单机上（无需 `sudo`、不修改任何系统路由）快速验证服务端、客户端与原生 `oxiview` 桌面 UI 的编译及本地 QUIC 握手：

```sh
# 终端 1：在 127.0.0.1:4433 启动使用临时开发证书的本地 QUIC 服务端
cargo run --release -p dodo-server

# 终端 2：在隔离状态目录下执行 QUIC PING/PONG 往返连通测试（输出 "ok <uuid>" 即表示成功）
DODO_STATE_DIR=/tmp/dodo-local-smoke cargo run --release -p dodo-client -- --ping --server 127.0.0.1:4433

# 可选：在 macOS 上启动原生 oxiview 桌面窗口，或在任意系统上执行无头 UI 渲染校验
cargo run --release -p dodo-ui
cargo run --release -p dodo-ui -- --headless
```

验证无误后，在终端 1 按 `Ctrl+C` 停止本地测试服务。

### 第三步：构建并配置服务端 `dodo-server`（Linux）

准备一台拥有公网 IPv4 地址的 Linux 服务器（推荐 Debian 12+ / Ubuntu 22.04+ 或 AlmaLinux 9 `x86_64`）。

**3a. 编译并安装 `dodo-server`：**

如果 Linux 服务器内存 **≥ 2 GiB**，可直接按第一步在服务器上克隆源码并原地编译安装：

```sh
cargo build --release -p dodo-server
sudo ./deploy/linux/install-server.sh
```

*（新手提示：如果云服务器仅有 1 GiB 内存，直接在服务器上编译 Rust 可能因内存不足被系统终止。此时可在装有 Docker 的本地 Mac 或电脑上运行 `./scripts/package-linux-amd64.sh`——Debian 系服务器可运行 `DODO_PACKAGE_DISTRO=debian ./scripts/package-linux-amd64.sh`——将生成的 `dist/dodo-server-linux-x86_64-*.tar.gz` 上传至服务器解压后执行 `sudo ./install.sh` 即可。）*

`install-server.sh` 会自动创建无特权运行用户 `dodo`、二进制 `/usr/local/bin/dodo-server`、证书目录 `/etc/dodo-plus/certs/`、配置模板 `/etc/dodo-plus/server.yaml` 以及 [`deploy/linux/dodo-server.service`](deploy/linux/dodo-server.service) 系统服务。

**3b. 生成服务端 TLS 证书：**

客户端连接时会严格校验服务端证书链，并核对证书的 **Subject Alternative Name（`SAN`）** 是否与配置中的 `sni` 域名（或 IP）一致。将下方命令中的 `203.0.113.10` 替换为你服务器的真实公网 IPv4（若有域名可将 `vpn.example.com` 替换为你的域名；若无域名，保留 `vpn.example.com` 作为自定义 SNI 即可）：

```sh
SERVER_IP="203.0.113.10"
SERVER_SNI="vpn.example.com"

sudo openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /etc/dodo-plus/ca.key \
  -out /etc/dodo-plus/certs/ca.crt \
  -days 3650 -subj "/CN=Edge Internal Root CA"

sudo openssl req -newkey rsa:2048 -nodes \
  -keyout /etc/dodo-plus/certs/server.key \
  -out /tmp/dodo-server.csr \
  -subj "/CN=${SERVER_SNI}"

printf "[v3]\nsubjectAltName=DNS:%s,IP:%s\nbasicConstraints=CA:FALSE\n" "${SERVER_SNI}" "${SERVER_IP}" \
  | sudo tee /tmp/dodo-san.cnf >/dev/null

sudo openssl x509 -req -in /tmp/dodo-server.csr \
  -CA /etc/dodo-plus/certs/ca.crt \
  -CAkey /etc/dodo-plus/ca.key -CAcreateserial -CAserial /etc/dodo-plus/ca.srl \
  -out /etc/dodo-plus/certs/server.crt \
  -days 825 -extfile /tmp/dodo-san.cnf -extensions v3

sudo rm -f /tmp/dodo-server.csr /tmp/dodo-san.cnf
sudo chown root:root /etc/dodo-plus/ca.key /etc/dodo-plus/ca.srl
sudo chmod 0600 /etc/dodo-plus/ca.key /etc/dodo-plus/ca.srl
sudo chown root:dodo /etc/dodo-plus/certs /etc/dodo-plus/certs/server.crt /etc/dodo-plus/certs/server.key /etc/dodo-plus/certs/ca.crt
sudo chmod 0750 /etc/dodo-plus/certs
sudo chmod 0640 /etc/dodo-plus/certs/server.crt /etc/dodo-plus/certs/server.key /etc/dodo-plus/certs/ca.crt
```

**3c. 编辑 `/etc/dodo-plus/server.yaml` 并放行防火墙端口：**

编辑 `/etc/dodo-plus/server.yaml`（执行 `sudo nano /etc/dodo-plus/server.yaml`，权限保持 `0640`、`root:dodo`；参考模板见 [`deploy/linux/server.example.yaml`](deploy/linux/server.example.yaml)）：

```yaml
kind: server
listen: "0.0.0.0:443"          # 主通道：QUIC / HTTP/3 UDP 监听端口
tls_tcp:
  listen: "0.0.0.0:8443"       # 可选备用通道：TLS 1.3 / HTTP/2 TCP 监听端口（不需要可删去）
datapath: udp
sni: vpn.example.com           # 必须与上方 server.crt 证书 SAN 中的 DNS 名称一致
tls:
  mode: files
  cert: /etc/dodo-plus/certs/server.crt
  key: /etc/dodo-plus/certs/server.key
  ca: /etc/dodo-plus/certs/ca.crt
auth:
  require_session: true
  users_file: /etc/dodo-plus/users.yaml
# 可选：云端共享域名与 IP-CIDR 分流规则（客户端认证后拉取，修改文件后执行 `sudo dodo-server --profile /etc/dodo-plus/server.yaml --apply-cloud-rules` 离线校验并向所有在线客户端动态推送）
# cloud_rules_file: /etc/dodo-plus/cloud-rules.yaml
```

随后在云厂商安全组与服务器系统防火墙（`ufw` 或 `firewalld`）中放行 **`443/udp`**（若启用了 `tls_tcp`，同时放行 **`8443/tcp`**）。更多容器部署与 Linux 内核 BBR 调优说明见 [`docs/deploy-server.md`](docs/deploy-server.md) 与 [`docs/production-server.md`](docs/production-server.md)。

### 第四步：创建账号并签发客户端 Profile

继续在 Linux 服务器上执行一条命令，将新用户密码以 Argon2id 哈希写入 `/etc/dodo-plus/users.yaml`，并同时导出一份单文件客户端配置 `alice.dodo.yaml`（内含服务器地址、SNI、TCP 备用地址与内联 CA 证书，**不会**写入明文密码；详见 [`scripts/issue-client-profile.sh`](scripts/issue-client-profile.sh) 与 [`docs/prod-tls.md`](docs/prod-tls.md)）。服务已在运行时会重新加载 `users.yaml`，增减账号或上下线不需要重启：

```sh
# 1. 添加账号 "alice" 到 users.yaml，并导出便携式客户端配置文件 alice.dodo.yaml
#    请将 203.0.113.10:443 替换为你服务器的公网 IP:端口（或 域名:端口）
sudo DODO_PASSWORD='change-me-strong-password' /usr/local/bin/dodo-server \
  --profile /etc/dodo-plus/server.yaml \
  --add-user \
  --issue-client-profile \
  --remote 203.0.113.10:443 \
  --sni vpn.example.com \
  --username alice \
  -o "$HOME/alice.dodo.yaml"

sudo chown "$(id -u):$(id -g)" "$HOME/alice.dodo.yaml"
chmod 0600 "$HOME/alice.dodo.yaml"

# 2. 离线校验服务端与客户端配置配对是否完全合法
sudo /usr/local/bin/dodo-server \
  --verify-config /etc/dodo-plus/server.yaml \
  --verify-client-config "$HOME/alice.dodo.yaml" \
  --strict-files

# 3. 首次启动 dodo-server。之后改 users.yaml 不必重启。
sudo systemctl restart dodo-server
sudo systemctl status dodo-server --no-pager
```

将生成的 `alice.dodo.yaml` 下载到你的本地电脑（例如在本地终端执行：`scp user@203.0.113.10:~/alice.dodo.yaml ./`）。

### 第五步：构建并连接客户端（macOS 原生桌面端或 CLI）

**方式 A —— macOS 原生 `oxiview` 桌面应用（推荐日常使用）：**

在本地 Mac 的 `dodo-plus` 仓库目录中，从源码一键构建 `DodoPlus.app`（脚本会自动编译 `dodo-ui`、`dodo-client`、`dodo-helper` 与 `dodo-dns-stub`，将特权守护进程模板嵌入 `Contents/Helpers/` 并启动应用；详见 [`scripts/rebuild-macos-app.sh`](scripts/rebuild-macos-app.sh)）：

```sh
# 快速构建 Release 版 target/release/DodoPlus.app 并立即打开
./scripts/rebuild-macos-app.sh --release --embed-helpers --open

# 打包仅适用于 Apple Silicon（arm64）的应用及辅助程序，输出到 target/dmg/DodoPlus-macos.dmg
./scripts/package-macos-dmg.sh
```

*（如果将未做 Apple 开发者公证的 `DodoPlus.app` 通过浏览器或隔空投送复制到另一台 Mac，遇到 Gatekeeper 提示「已损坏」，执行 `xattr -cr /Applications/DodoPlus.app` 清除隔离属性即可；详见 [`docs/signing.md`](docs/signing.md)。）*

打开 **Dodo Plus** 窗口后按顺序完成首次连接：

1. 在侧栏 **连接配置** 旁点击 **管理**。
2. 点击 **选择 .yaml**，选中刚才下载的 `alice.dodo.yaml`，也可直接粘贴内容。确认名称后点击 **新增配置**，新配置将成为当前配置。
3. 在 **登录账号** 卡片中填入用户名 `alice` 与第四步设置的密码，点击 **保存凭据**。
4. 切回左侧 **状态** 页，在顶部栏确认分流模式为 **规则**（默认国内直连、海外走隧道）或 **全局**，点击 **连接**：
   - **首次连接**时，macOS 会弹出**一次**系统管理员密码框，用于将 `app.dodoplus.helper` 与 `app.dodoplus.dns-stub` 安装为常驻系统 LaunchDaemon；安装完成后，后续日常连接、断开或重启应用均不再弹窗（[`docs/macos-launchdaemon.md`](docs/macos-launchdaemon.md)）。
   - 如果所处网络阻断了 UDP，可前往 **设置 → 连接传输与容量**，将传输协议从 **QUIC** 切换为 **TCP（兼容）**，保存后重连即可。

要切换配置，先断开连接，再点击侧栏中已保存的配置名称，按需重新连接。要修改名称或 YAML，在 **管理** 中点击 **更新当前**。**删除当前配置** 需要再次确认。详见[桌面多配置与升级迁移](docs/desktop-profiles.md)。

**方式 B —— 命令行守护进程（macOS 或 Linux CLI）：**

```sh
# 1. 从源码编译客户端、特权 Helper 与 DNS Stub
cargo build --release -p dodo-client -p dodo-helper -p dodo-dns-stub

# 2. 先在无特权/不建 TUN 状态下测试与远端服务器的 TLS + QUIC 握手（输出 "ok <uuid>"）
./target/release/dodo-client --ping --profile ./alice.dodo.yaml

# 3a. macOS 下安装一次系统 LaunchDaemon Helper，并启动客户端守护进程
./scripts/install-helper-launchdaemon.sh
DODO_PASSWORD='change-me-strong-password' ./target/release/dodo-client \
  --profile ./alice.dodo.yaml \
  --apply-netcfg

# 3b. 打开另一个终端（或打开 dodo-ui），通过控制套接字发送连接指令
printf '{"op":"connect"}\n' | nc -U /tmp/dodo-plus-client.sock
```

命令行下需要断开连接时，执行 `printf '{"op":"disconnect"}\n' | nc -U /tmp/dodo-plus-client.sock` 或对 `dodo-client` 按 `Ctrl+C` 即可自动恢复路由与 DNS。在 Linux 客户端使用 `/dev/net/tun` 时，可先在后台运行 `sudo ./target/release/dodo-helper --sock /tmp/dodo-plus-helper.sock`，再为 `dodo-client` 传入 `--helper-sock /tmp/dodo-plus-helper.sock`。

### 从源码打包 Android APK

在 macOS 或 Linux 上安装 JDK 17、Python 3、CMake 和 Android SDK 命令行工具，将 `ANDROID_HOME` 指向 SDK。首次安装依赖后，只需重复最后一条命令。脚本直接使用 NDK Clang，无需 `cargo-ndk`。

```sh
rustup target add --toolchain 1.100.1 aarch64-linux-android x86_64-linux-android
sdkmanager "platforms;android-36" "build-tools;35.0.0" "ndk;28.2.13676358"
./scripts/build-android.sh --apk --release
```

脚本生成 Kotlin 绑定，检查两个 ABI 的 ELF 和 APK ZIP 16 KB 对齐及签名，输出 `dist/dodo-plus-android-release.apk` 和 SHA-256。可用 `--debug` 构建调试版。若 Gradle 输出未签名的 Release 包，脚本会用本机调试密钥签名，仅供安装测试。正式发布前请在 Gradle 中配置发布签名。

若项目中尚无 GeoIP 资源，脚本依次查找 `$DODO_GEOIP_DB` 和 `~/.config/dodo-plus/GeoLite2-Country.mmdb`。请仅打包有权分发的数据库。加上 `--require-geoip` 可在缺失时中止构建。

## 平台支持状态与近期计划

### Connect 客户端路线图

- [x] ✅ **macOS Connect Client** —— 基于 [`oxiview`](https://github.com/oxiview/oxiview) 的 Metal GPU 原生自绘桌面客户端（`DodoPlus.app`）、LaunchDaemon 特权 Helper、`:53` DNS Stub 与 Apple Silicon DMG 打包
- [x] ✅ **Android Connect Client** —— 支持 Android 16+（API 36）与 HarmonyOS 7.0+（卓易通兼容）的原生移动客户端（`app.dodoplus`），Jetpack Compose + `dodo-mobile` UniFFI，16 KB 页对齐 APK
- [ ] **Windows Connect Client** —— 近期计划：基于 [`oxiview`](https://github.com/oxiview/oxiview) Win32/D3D12 的原生自绘桌面客户端 + Wintun 特权服务 Helper
- [ ] **iOS Connect Client** —— 近期计划：遵循 [`DESIGN_APP.md`](DESIGN_APP.md) 规范的 SwiftUI 原生移动客户端 + Network Extension（`NEPacketTunnelProvider`）+ `dodo-mobile` UniFFI

### 全组件支持矩阵

| 组件 / 平台 | 当前状态 | 原生技术栈与覆盖范围 |
| --- | --- | --- |
| ✅ **macOS Connect Client**（`aarch64` 与 `x86_64`） | **已完整交付** | 基于 [`oxiview`](https://github.com/oxiview/oxiview) 的 Metal GPU 原生自绘桌面端（`DodoPlus.app`）、`utun` + `SCM_RIGHTS` LaunchDaemon Helper、`:53` DNS Stub、arm64 DMG 与签名公证脚本 |
| ✅ **Android Connect Client**（`Android 16+` API 36 与 `HarmonyOS 7.0+` 卓易通兼容） | **已完整交付（源码 APK）** | `arm64-v8a` 与 `x86_64` 16 KB 对齐 APK，Kotlin + Jetpack Compose + `crates/dodo-mobile` UniFFI；卓易通接管容器内 Android 应用。[移动端设计](DESIGN_APP.md) · [客户端架构](docs/android-client.md) |
| **Windows Connect Client**（`x86_64` 与 `arm64`） | **近期计划** | 纯领域客户端与 UI 代码已具备跨平台可移植性；推进 Win32/D3D12 `oxiview` 原生桌面窗口与 Wintun 特权服务后端 |
| **iOS Connect Client**（`arm64`） | **近期计划** | 共享 [`DESIGN_APP.md`](DESIGN_APP.md) 移动交互规范，采用 SwiftUI + Network Extension（`NEPacketTunnelProvider`）复用 `crates/dodo-mobile` UniFFI 核心 |
| **Linux 服务端**（`x86_64` 与 `arm64`） | **生产就绪** | AlmaLinux 9 与 Debian Bookworm+ `systemd` 服务、防断连 `upgrade.sh --detach`、Docker Compose、每套接字 Linux 内核 TCP BBR、`--apply-cloud-rules` 动态规则热广播、Unix 管理套接字与 Prometheus 指标 |
| **无头 UI 渲染验证**（macOS / Linux / Windows） | **已完整交付** | 基于 `oxiview` `HeadlessPlatform` + `vello_cpu` 软件光栅化（`dodo-plus --headless` 与 `--render`） |
| **Linux 客户端守护进程** | **CLI / 守护进程** | `dodo-client` + `dodo-helper`（`/dev/net/tun` 与绑定物理网卡的 `DIRECT` 套接字）；Linux 原生 Wayland/X11 桌面窗口跟随 `oxiview` Linux 后端演进 |

## 开发与本地验证

工作区工具链固定为 **Rust `1.100.1` 稳定版**（2024 Edition）。在仓库根目录可运行全套单元测试、无头 `oxiview` UI 光栅化检查以及无特权模拟数据面验收脚本：

```sh
cargo check --workspace
cargo test --workspace --locked
cargo run -p dodo-ui -- --headless

# 分阶段自动化验证脚本（P0–P2、U1–U2 及 TLS 验证无需 root 或 Docker；P3–P4 使用 Docker）
./scripts/verify-p0.sh
./scripts/verify-p1.sh
./scripts/verify-p2-mock.sh
./scripts/verify-u1-classify-mock.sh
./scripts/verify-u2-direct-tcp.sh
./scripts/verify-prod-tls.sh
./scripts/verify-p3-docker.sh
./scripts/verify-p4-udp-docker.sh
```

`verify-p0.sh` 至 `verify-p2-mock.sh` 在无需 `sudo` 的前提下覆盖工作区单测、分流规则匹配、控制套接字 `connect`/`get_state` 真实握手、`--mock-tun` `SCM_RIGHTS` 描述符传递以及 `dodo-ui --headless` 全屏渲染校验。`verify-prod-tls.sh` 会自动在已 gitignore 的 `fixtures/tls/` 下生成临时测试 CA 与服务端证书（[`scripts/gen-prod-tls-fixtures.sh`](scripts/gen-prod-tls-fixtures.sh)），完成 Argon2 登录与错误 CA 拒绝测试。若手工执行特权真机测试时因强杀进程残留了 `dodo-client`、`utun` 或测试 DNS 配置，运行 [`./scripts/cleanup-dodo-plus.sh`](scripts/cleanup-dodo-plus.sh) 即可一键清理恢复（[ADR 0002](docs/adr/0002-residual-cleanup.md) · [手工验收清单](docs/manual-acceptance.md) · [会话认证](docs/session-auth.md) · [一键 VPN 脚本](docs/one-click-vpn.md)）。

[领域上下文](CONTEXT.md) · [桌面端 UI 规范](DESIGN.md) · [移动端 UI 规范](DESIGN_APP.md) · [ADR 索引](docs/decisions.md) · [Profile 与认证](docs/profiles.md) · [双传输协议](docs/transport-protocol.md)

Dodo Plus 采用 [MIT + NO CLAUDE 许可证（MITNC-1.0）](LICENSE)。版权所有 © 2026 The dodo-plus Authors。

[含本地补丁的 h2](vendor/h2/DODO-PATCH.md) 保留原有的 [MIT 许可证](vendor/h2/LICENSE)。Gradle Wrapper 采用 [Apache-2.0 许可证](android/gradle/wrapper/LICENSE-APACHE)。
