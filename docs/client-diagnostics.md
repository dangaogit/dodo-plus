# QUIC / TCP 连接故障诊断

默认开启，无需 DEBUG。覆盖“已有 QUIC 断开、随后新连接也失败、切回 TCP 正常”的时间线；不会自动切换用户选择的传输、修改系统路由或调整 QUIC 超时。

## 使用

1. 构建并使用新版 App：`./scripts/rebuild-macos-app.sh --embed-helpers`。完全退出旧 App 后打开新 App；连接时按现有流程更新内置 helper。旧客户端/旧 helper 不具备新增采集能力。
2. 正常使用 QUIC。采集自动进行；故障时无需先开日志或终端。
3. 下次异常后进入「高级 → 导出诊断包 → 保存为文件」或「复制全部」。可以先切回 TCP，故障历史仍保留；重启客户端后持久化历史仍可导出。
4. 报告保留 IP、端口、路由、接口、域名与时间戳，便于对应路由器/服务端日志。凭据、token、内联私钥和配置中的 auth 会脱敏。抓取的业务载荷、TLS 密钥和原始 pcap 不会写入诊断包。

`get_diagnostics` 控制请求也可直接读取，`live: true` 加做当前网络对照；`live: false` 只导出现有历史。响应包含 schema、run_id、current、events、incident_before、persisted、collector error/timeout、截断与丢弃计数。旧客户端不支持时 UI 显式报告错误并继续收集宿主日志，不能把该部分视为“正常”。

## 覆盖矩阵

| 证据 | 采集点 | 能区分什么 |
| --- | --- | --- |
| UTC epoch 毫秒、进程单调时间、run_id、attempt_id | 每次启动/拨号/阶段失败/结束 | 跨进程时间线、重试次数、手动取消与失败、日志对应的拨号 |
| QUIC UDP socket_id、本地 IP/端口、目标、累计收发和字节、最近收发间隔、OS 错误码 | socket 建立、每 2 秒、销毁；握手完成前也采集 | 新握手到底有没有发包；无回包与本机发送报错；重连是否换了端口 |
| UDP 包大小分桶（<1200、1200、1201–1399、≥1400）、初始 socket 缓冲区 | 实际 Quinn socket，正确计入 GSO/GRO 分段 | 大小包差异、发送突发；不读取载荷 |
| RTT、拥塞窗口、MTU、丢包/丢字节、拥塞事件、MTU 探测/丢失/黑洞、全部 frame 计数 | 活跃会话每 5 秒；原日志还保留连接/周期/关闭/清理快照 | UDP 黑洞、拥塞、MTU 探测异常、流控/stream 信用阻塞 |
| TUN reader 阶段/停留时间、包数、流数、队列、预算、FD、累计上下行 | 会话快照 | 网络没回应与本地数据面卡住/资源耗尽 |
| 握手、PING、认证、tunnel、helper、路由安装、ready、关闭原因、自动重试退避 | 原有 `[DODO-DIAG]` 埋点进入独立记录器 | 哪个阶段失败、握手超时与应用拒绝、自动重连是否实际执行 |
| 到服务器和默认网关的路由、接口地址/MTU、接口错误/丢包、ARP、UDP 系统计数、DNS、网络可达性、客户端 CPU/RSS | 建连、QUIC 每分钟基线、异常自动触发、手动导出 | 接口/路由/DNS 变化、局域网异常、进程资源压力；失败前后可比 |
| 同配置服务器 TCP 端点的直接 connect + TLS/H2 PING；macOS 网关/服务器 ICMP Echo | 同上，带耗时、成功/拒绝/超时及 OS 错误 | QUIC 不通时 TCP/TLS 是否仍可达；ICMP Echo 单独列出，不当作 UDP 测试 |
| IPv4 ICMP type/code、来源、目的、next-hop MTU、引用的原始 UDP 五元组/DF/长度 | helper 在物理接口持续观察，仅匹配配置服务器 UDP 端点 | 端口不可达、管理策略拒绝、需要分片、路由错误与具体 QUIC socket 的对应 |
| 服务端接收 QUIC、握手结果、PING UUID、传输快照、FD/容量、拒绝连接累计数 | 新版 server 的 INFO 日志 | 服务端是否见到握手/应用 PING、服务端资源是否拒绝连接 |

TCP/TLS 对照只发送 PING，不发送 AUTH/SESSION，也不注册或替换业务会话。只访问配置中的 TCP 端点，不猜测端口、不扫描网络；未配置时标明 skipped。macOS TCP connect 绑定物理接口；TLS/H2 PING 使用服务器排除路由，并同时记录实际路由。生产配置必须通过正常 TLS 校验。

自动网络采集同时最多一组；常规采集和故障采集各有 30 秒限频，触发被合并时会记录 skipped。每个系统命令最多 2 秒、stdout 16 KiB / stderr 4 KiB；TCP connect 最多 3 秒，TLS/H2 PING 最多 5 秒。正常 QUIC 基线每分钟一次。命令失败、权限不足、无 helper、旧 helper、不支持的抓包链路类型都显式记录。

ICMP observer 由现有授权 helper 启动固定 tcpdump 命令，snaplen 160，原始数据只在管道中解析。仅保留最近 128 条相关 ICMP 头。每 30 秒续租，65 秒无续租停止；helper 即使意外退出，管道关闭也会让监督进程结束并回收 tcpdump。观察器开始前存在短暂窗口，status=starting 不等于已经捕获；换接口时旧记录随下一次读取一起返回。

## Android 网页打不开时的对照方法

先记录故障时间并导出一次诊断包，保持协议和分流模式不变，在「诊断 → 网络工具箱」刷新 DNS 与分流缓存，再访问同一页面。若仍未恢复，可单独启用「QUIC 可靠 UDP」并重连一次进行对照。一次重连本身也可能恢复网络，请结合计数变化判断。

- `mobile_network_policy` 包含 Fake-IP、手动兼容和可靠 UDP 偏好，以及底层切网、解析器变化、元数据更新和 socket 保护计数。`datapath.path_stats.h3_datagram_enabled` 表示当前会话实际使用的模式。
- `datapath.path_stats` 分开统计 DNS、直连与隧道 TCP、直连 UDP 和 Fake-IP UDP。对照同一会话中故障前后的增量。`dns_repair` 事件保留手动刷新前的计数，`mobile_network_change` 记录会影响解析或承载的变化。
- `h3_datagram` 中的 `burst_queued` 表示暂时排队，`burst_recovered` 表示重试后成功提交，`burst_expired` 和 `burst_full` 分别表示过期和队列已满。发送端的这些计数无法证明对端已收到报文。
- 导出包含至多 100 条 DNS 命中记录。系统或应用复用缓存时，访问可能没有新的 DNS 记录。

### 区分 Android 切网和原路径失效

`mobile_network_change` 的 `Handover` 表示承载网络或网段变化，`Recovered` 表示同一承载恢复验证或短时间内切走又切回。后者在已连接时触发 `mobile_path_probe`，可按 `session_gen` 查看耗时及结果。探活失败后应看到新一轮 `connect_attempt_begin`。只要生效的地址和路由计划等保持不变，切网重连可以没有新的 `mobile_tun_established`。探活成功只证明当时隧道能往返，旧应用连接仍需重新建立。

### 排查微信和浏览器同时打不开网页

1. 在保持连接的情况下，记录时间，在两个应用中各重试同一页面。相隔约 5 秒重复一次，随后在「诊断」导出报告。先保留现场，再尝试恢复。
2. 在「诊断 → 网络工具箱」选择「重建 VPN 接口」，等待操作完成后重试并再次导出。此操作会让 Android 重新建立当前 VPN 接口，沿用现有协议和分应用规则，可能短暂影响已有连接。
3. 对照相同时间段的 `path_stats.tun_packets` 和 `path_stats.tun_ingress`。前者是 TUN 读入总包数，后者在虚拟 DNS 拦截和分流前统计。IPv4 的 `web_tcp_syn` 包含发往 80 和 443 的初始 SYN 及其重传，`udp_443` 是发往 443 的 UDP 包数。`virtual_dns_udp` 和 `virtual_dns_tcp_syn` 记录发往虚拟 DNS 的 UDP 包和 TCP 建连请求。`ipv6_packets` 统计收到的 IPv6 包。连接复用可能不新增 SYN，后台应用也会贡献计数，不能仅凭这些计数识别应用。
4. `platform_network.validated` 仅表示底层网络状态。`applied_vpn_summary_json.observation` 记录 Android 向 Dodo 进程报告的 VPN 地址、DNS、默认路由和验证状态，以及绑定底层网络的调用结果。容器限制可能导致信息不可见。此处无法确认宿主系统中其他应用的实际路径。

断开后导出时，优先查看 `before_tun_teardown`。该事件记录关闭转发前的计数，避免把关闭过程中出现的读错误当作访问失败。`before_tun_rebuild` 对应请求重建接口前的状态。导出空间不足时，优先保留最近一次会话的首尾样本、错误与连接变化。

### 比较冷启动和同进程重连

在同一网络和规则下，分别测试退出进程后的首次连接和保留进程的再次连接。先用鸿蒙原生浏览器打开网页，记录测试时间，再导出报告。对照相邻的 `connect_attempt_begin`、`initial_cloud_routes` 和 `mobile_tun_established`。云规则状态 `ready` 表示建接口前已收到快照，`pending` 表示等待超过 1.5 秒并转入后台接收，`unavailable` 表示读取出错。没有启用或协商云规则时不等待。每个 `mobile_tun_established` 对应一次成功取得接口描述符，`exclude_count` 是提交给平台的排除路由数量。延迟到达的规则、真实路由变化、手动重建都可能导致再次建接口。

## 持久化和故障窗口

目录：`~/.config/dodo-plus/diagnostics/`；支持现有 `DODO_STATE_DIR`。目录权限 0700，文件 0600。

- 内存最多 2048 条 / 2 MiB；普通日志洪泛不会挤占独立诊断记录器。
- `events.jsonl`、`events.1.jsonl`、`events.2.jsonl`：每份最多 4 MiB，循环保留。
- `incident.json`：首次故障时固定最近最多 256 条事件，防止重试洪泛马上覆盖。10 分钟内合并到同一故障窗口。
- `incident-after.jsonl`：故障后 5 分钟的追加证据，最多 2 MiB，满时显式标记 recording_truncated。
- 下一次新窗口把上述故障文件移为 previous，因此保留最近两次窗口。切回 TCP 或重启不会主动清空它们。
- 导出包含当前内存、两次故障窗口、每份滚动日志最后 512 KiB，以及宿主/Helper 日志尾部。所有截断和读文件失败都显示在报告中。磁盘队列有界；写入失败/队列丢弃也显示，不能无条件保证掉电瞬间尚未落盘的最后几条事件。

进程内 `connection_id` 与 `session_gen` 不跨重启唯一，必须连同 run_id 使用。客户端/服务端可通过非认证用途的 PING UUID 对应；NAT 后的客户端公网端口应以服务端看到的 remote 为准。QUIC/UDP 是累计计数，需比较连续样本增量；TUN 字节是进程累计，队列/FD 是瞬时值。单调时间与 UTC 同时保留，用于识别时钟校正/睡眠造成的时间差。

## 判读和观测边界

- 新 socket 发包增加、收包保持 0，同时同服务器 TCP/TLS 成功：支持“QUIC/UDP 路径或服务端 UDP 处理异常”，不能仅凭客户端确定是核心交换机、边界路由器、运营商还是远端防火墙。
- socket 有 UDP 回包但握手仍失败：检查握手/TLS 错误；QUIC 会话有 ACK 但数据不前进：检查 frame、流控、TUN reader 和容量。
- ICMP Type 3 / Code 3：引用端口不可达；Code 4：结合 MTU 和 next-hop MTU；Code 13：管理策略拒绝。必须核对引用的 UDP 地址/端口，而不是只看 ICMP 来源。
- 客户端只能收到到达物理网卡的 ICMP。**被边界路由器在 WAN 侧丢弃的 ICMP，任何客户端采集都无法补回**；仍需要路由器同时间段的 ICMP type/code/地址/动作，或 WAN 侧抓包。
- 当前 ICMP 解析覆盖产品 IPv4 路径；IPv6、抓包权限不足、未安装 tcpdump、未更新 helper 或未知链路封装会明确报告不可用。没有 ICMP 记录不能证明路径正常。
- UDP send 成功只代表本地 socket 接受，不证明报文离开网卡或到达服务器。诊断不将这一点当成端到端送达。
- 服务端新增埋点需要更新服务端二进制才生效；客户端包不能自动读取远程主机或交换机管理信息。
- TCP 模式下的速度上限不是这次补丁的修复目标；诊断也不宣称已经修复原始 QUIC 断连。

## 验证

- `cargo test -p dodo-client -p dodo-helper -p dodo-bridge -p dodo-server`：socket 黑洞、TCP 拒绝/成功、ICMP 引用头/MTU、抓包进程回收、循环持久化、协议兼容等。
- `cargo test -p dodo-ui` + `cargo run -q -p dodo-ui -- --headless`：验证诊断包格式化、脱敏与全屏幕渲染。
- `cargo build -p dodo-client -p dodo-server && python3 scripts/verify-client-diagnostics.py`：仅 localhost，先建立 QUIC，再用 UDP relay 静默丢包，等待实际 45 秒路径检测和新建连接失败；断言握手发送无回包但 TCP/TLS 正常，切回 TCP 后证据保留，重启后从磁盘恢复。不会使用 helper、改变系统 DNS/路由或干扰现有 VPN。

## 历史记录：旧壳层 FD 耗尽已随纯 Rust UI 架构彻底移除

早期 macOS 壳层在反复拉起子进程时曾出现日志句柄泄漏；当前 `dodo-ui` 采用纯 Rust `oxiview` 客户端直连 `dodo-client` 控制套接字，不再存在旧壳层进程托管泄漏路径。
