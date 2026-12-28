# 双传输协议与 M1 使用说明

## 2026-10-20：可配置 TCP 数据通道

新版本支持数据通道数预设/自定义，另有 1 条 DNS/控制保留连接。服务端 `capacity.max_tcp_channels` 为 0–64，默认 16，实际上限受 FD、内存、`max_clients` 与窗口约束。0 为单连接兼容模式。自动模式先建立 4 条固定通道。未协商弹性分配时，启用 H2 Capsule 且 PING 耗时达到 200 ms 时尝试 8 条。自动和手动值都受资源与协商上限约束，保存后重连生效。协议、资源公式与故障语义见 [ADR 0006](adr/0006-tcp-connection-group.md) 与 [数据面容量配置](datapath-capacity.md)。

下文“一会话一 TCP”是 M1/无池能力的兼容契约。池模式通过 `/dodo/v1/pool` 的 CREATE 建池、REPLACE 修复断开的成员。成员在 ping 路径上用一次性票据 ATTACH。认证仅在主连接完成，成员共享生命周期及流数预算。每条数据连接使用独立接收窗口，建池后主连接的目标接收窗口至多 256 KiB。

默认 `--max-clients 8` 时，服务端按登录会话计数，最多 8 人。认证后，支持 `pool_fair_v1` 的自动 H2 CONNECT 客户端通过控制连接向池路径发送 `SHARE <当前数据通道数>`，服务端回复 `SHARE <目标总数> [一次性票据]`。1–4 人目标为每人 8 条，5、6、7、8 人目标依次为 6、5、4、4 条，另有独立控制连接。实际通道数受两端资源和配置上限约束。客户端每 5 秒查询，扩容时逐条 ATTACH 并再次查询。服务端签发和接收票据时都会核对额度。缩容时只让额外通道上的存量 TCP 流自然结束，新流转到剩余成员。固定成员继续承载 UDP，手动模式和旧客户端维持原有协商。

第 5 人接入后，服务端按在线数限制每个会话新增的 CONNECT 和 ConnectHost，覆盖 H2 和 H3。已有连接超过新额度时不强制断流。此策略分配并发资源，不做带宽整形。

协商 `pool_rotate_v1` 后，客户端按槽位错峰发送 `ROTATE <slot>`，基础间隔由 `DODO_H2_ROTATE_SECS` 设置，默认 1800 秒，0 关闭。ROTATE 仅签发一次性票据。收到 ATTACHED 后新流才切换到新成员，已有流在原成员上自然结束。启用共享 UDP 时，客户端重新打开共享通道，保留连接组 NAT。每个槽位最多同时排空一个旧成员。若仍在排空或物理配额不足，本次轮换可以失败，现有连接继续工作。主连接结束时关闭整组，包括排空中的成员。

M1 支持手动选择 `quic` 或 `tls_tcp`。没有 `auto`、备用探测或运行中质量切换；传入 `auto` 会报配置错误。QUIC 默认使用 H3，`dodo/0` 仅作为兼容路径。传输选择与 `off / rule / global` 分流模式独立。

## Phase 1 B3: HTTP/3

QUIC now uses real HTTP/3 with ALPN `h3`, static/literal QPACK, SETTINGS,
HEADERS and DATA. H3/H2 share streaming POST ping/auth/ip paths and stage
validation; pool requests remain H2-only. An accepted stage receives 200 before
its body is read; unknown paths or wrong stages receive 404. IP payload framing
was unchanged in B3. The sections below describe the subsequent TCP CONNECT
and Datagram data paths.
Both endpoints advertise HTTP Datagram support; QUIC reserves 1 MiB each for
send/receive datagram buffers and permits 16 unidirectional streams.

With legacy support enabled, the server selects `dodo/0` when a client offers
both `h3` and `dodo/0`. The October 2026 client advertised both while sending
only legacy frames. Current clients offer one protocol per handshake and
continue to select H3 by default.

H3 closes with H3_NO_ERROR (0x100), mapping fixed reason phrases `dodo:kick` and
`dodo:replace` back to terminal application codes 2/3. New H2 clients advertise
`x-dodo-close: reason-v1`; servers then use NO_ERROR plus the same debug data.
Old H2 clients retain private GOAWAY codes; new clients accept both formats.
The narrowly scoped dependency patch is documented in `vendor/h2/DODO-PATCH.md`.

CAPACITY internally uses v2 with `features: ["h3"]`. **Old readers explicitly
reject version 2**, so legacy QUIC/H2 responses retain a v1 envelope with the
backward-compatible features field; H3 receives v2. New readers accept both.
This corrects the original migration plan's assumption about old readers.
See [ADR 0008](adr/0008-http-semantic-transport.md).

## 配置与连接

服务端保留原 UDP listener，按需启用独立 TCP 端口：

```yaml
kind: server
listen: 0.0.0.0:443
tls_tcp:
  listen: 0.0.0.0:8443
# 沿用已有 tls.files（cert/key）和 auth 配置
```

```yaml
# 客户端 profile 的连接字段；TLS、认证和规则沿用已有配置
remote: vpn.example.com:443
transport:
  mode: tls_tcp
  tls_tcp_remote: vpn.example.com:8443
```

两个地址必须解析到同一个服务器 IPv4；允许不同端口。启动或导入时通过系统解析固定地址，再建立 Capture 的服务器排除路由。当前版本切换网络后如需更新 DNS 解析，应重新加载 profile / 重启客户端。TCP 不发送 QUIC 包，也不把 QUIC 封装进 TCP。

- 旧 profile 缺少 `transport` 时默认为 QUIC。
- 选择优先级：CLI `--transport` > 当前 profile 的本地偏好 > profile 的 mode > QUIC。
- `dodo-client --profile client.yaml --transport tls_tcp` 强制本次使用 TCP；`--tls-tcp-remote IP:PORT` 可覆盖 TCP 地址，仍检查同 IP。
- `dodo-server --profile server.yaml --tls-tcp-listen 0.0.0.0:8443` 可覆盖监听地址。
- 设置页选择“TCP（兼容）”并保存，下次连接生效；通过现有重连操作立即应用。状态显示实际使用的传输。
- 本地偏好按远端地址、TCP 地址、SNI、TLS 信任配置区分，不包含密码。另一个 profile 不继承旧服务器选择。CLI 覆盖在当前进程内始终优先。
- 缺少 TCP 地址时不能选择 TCP。导入 profile 前需要断开；导出保留 profile 配置，本地偏好不写回导出的 YAML。
- `issue-client` 在服务端配置 `tls_tcp.listen` 时附加同主机、该监听端口的 TCP 地址，默认仍为 QUIC。若做了端口映射，签发后将 `transport.tls_tcp_remote` 改成公网 TCP 端口；仅通过服务端 CLI 开启监听时也要手动补此字段。

新双传输 profile 需要包含本次 M1 的客户端版本。升级先服务端后客户端；回滚保留旧二进制及旧 profile 的配对副本。

## TCP 线协议

直连 HTTP/2 over TLS 1.3，ALPN 必须为 `h2`，关闭 early data。生产 `tls.files` 使用原 CA/SAN 验证；`tls.dev` 保留显式开发用的不验证证书行为。证书、密码错误不会退回其它传输。

每个逻辑双向流是一个流式 `POST`，HTTPS authority 为 SNI 与 TCP 端口，内容类型 `application/octet-stream`。不设置完整 body 长度。先收到响应头再传 DATA，响应头由 Session 接受该阶段后发送，不等待请求体结束。

| 顺序 | 路径 | body |
|---|---|---|
| 1 | `/dodo/v1/ping` | 既有 PING / PONG 和 CAPACITY v1 |
| 2 | `/dodo/v1/auth` | 既有 AUTH / AUTH_OK 或 SESSION / SESSION_OK；仅开发开放服务可省略 |
| 3… | `/dodo/v1/ip` | 既有长度前缀 + `FRAME_TYPE_IP`；主隧道及每 Flow 各占一个请求 |

H2 和 H3 服务端可在初始 PONG 的能力表中声明 `path_probe_v1`。新客户端在认证后的控制连接上每隔 15 秒发起一次空的 `POST /dodo/v1/ping`。同一 HTTP 流返回 200 即证明一次双向往返。连续 44 秒未获得往返确认，客户端关闭传输并按当前连接意图进入重连。服务端无需为探测创建目标连接或 IP 转发任务。与未声明此能力的对端通信时，客户端沿用原有检测，QUIC 观察收包，H2 等待连接关闭。

拒绝未知路径、错误方法/内容类型、阶段顺序错误。握手整体上限 8 秒；服务端控制流接收及 body 分别限时 15 秒，控制 body 最大 64 KiB。客户端握手、PING、AUTH、开主隧道每阶段限时 8 秒。用户断开会取消连接尝试。M1 没有 `/probe`。

服务端主动关闭使用私有 GOAWAY 原因 `0xd0d00000 | application_code`，其中 2 表示 kick、3 表示会话替换；客户端对这两种终止原因停止重连，直到用户再次连接。关闭 driver 最多等待 250 ms 刷新 GOAWAY，再保留 socket 250 ms，避免并行写入掩盖终止原因。

HTTP/2 END_STREAM 对应写半关闭；RST_STREAM 取消单流；连接关闭取消该连接上的所有流。DATA 分块边界与 IP 帧边界无关。协商的帧上限为 64 KiB，Capsule 批次目标为 16 KiB，先取得 credit 再写；接收按实际消费字节归还 credit，不复制到无界队列。连接由 Session 持有 driver，关闭或最后一个引用释放时终止 driver。

认证绑定物理 H2 连接，只支持直连或四层透传。不能直接放到会合并上游连接的七层反向代理/CDN 后方。真实 H2 不意味着流量不可识别。

## 容量、诊断与限制

两种传输共用 CAPACITY v1、FlowMux 队列预算、服务端 TCP 出站 permits、会话上限和 registry。H2 并发上限最多 1024，业务流最多 1008；保留主流/控制余量。单流与连接窗口来自既有容量配置，库内每流发送缓冲上限 64 KiB，CONNECT 复用两个 32 KiB 的发送缓冲区。头列表限制 8 KiB、待接收流队列不超过并发额度、reset 保留状态有界。

`get_status.transport` 返回 `configured`、`active`（未连接为 null）、`state`；`get_prefs/set_prefs` 支持 `transport_mode`，并返回 `tcp_available`。老请求未携带新字段时不清空偏好。TCP 诊断保留流量、队列和连接 ID，QUIC 专属丢包/拥塞字段不伪造为 TCP 指标。

M1 每 Session 使用一条底层 TCP 连接，丢包会阻塞其它 H2 流；实时 UDP 优先保证可达性。手动切换需要整会话重连，既有应用流可能中断。Phase 1 F2 默认在重连期间保留 TUN、路由和 DNS，暂停代理流量；主动断开、kick、会话替换和进程退出时恢复系统网络。保护范围及例外见 [ADR 0007](adr/0007-kill-switch.md)，不承诺活动流迁移或业务重放。

## 部署与回滚

TCP/443 已有 HTTPS 服务时，先使用 TCP/8443。同一数值端口的 TCP 与 UDP 可以并存；不要停止现有 HTTPS 服务。系统服务继续读取 `/etc/dodo-plus/server.yaml`，添加 `tls_tcp` 段后重启服务，按现有运维流程开放该 TCP 入站端口。

可选 Compose 文件为 [`deploy/docker/docker-compose.tls-tcp.yml`](../deploy/docker/docker-compose.tls-tcp.yml)，默认发布 UDP/4433、TCP/8443；配置目录以只读方式挂载，证书必须使用容器内路径。示例配置的 UDP 监听应为 `0.0.0.0:443`，TCP 配置为 `0.0.0.0:8443`。

回滚时将客户端选择改为 QUIC 并重连，再关闭服务端 TCP listener / TCP 端口发布。无需改规则、CA 或账号。

## 验证入口

```sh
cargo test -p dodo-transport -p dodo-core -p dodo-client -p dodo-server -p dodo-bridge
./scripts/verify-tls-tcp.sh --cycles 100
python3 scripts/verify-capacity.py --transport tls_tcp
# 1008 个真实 TCP 出站连接，需要足够 FD：
ulimit -n 8192
cargo test -p dodo-server tcp_egress_at_1008_live_streams -- --ignored --test-threads=1
```

进程验收使用临时可信证书、真实认证、UDP 黑洞、TCP/UDP echo、循环断连和偏好往返；不改变宿主防火墙。真实 TUN 与高峰长测的实测结果单独记录，不能用无 helper 验收替代。

真实 macOS 入口：`python3 scripts/verify-tls-tcp-tun.py --profile <隔离测试客户端.json>`。所需远端 HTTP/UDP/DNS fixture 契约见脚本说明；只允许空闲的真实 helper。它通过正常连接安装 Capture/DNS，并在 finally 中断开、校验网络恢复。

性能基准入口为 `python3 scripts/bench/run.py --matrix scripts/bench/matrix.yaml --transport quic,h3,h2`（Linux Docker / `tc netem`）。隐藏参数 `--tun-mock-pair <unix-sock>` 从 `SCM_RIGHTS` 接收带 AF 头的 datagram FD，运行真实 pump，同时禁止 helper/netcfg；不改变任何线上线格式。负载、CPU 和丢包统计口径见 [bench README](../scripts/bench/README.md)。

- TUN 读写路径将 AF 头和 L3 合并以单次 `writev` 写出，读取复用缓冲区；AF 头与隧道线格式均不变。
- 流表回收保留每流协议语义，采用命中槽、容量冷路径与周期 sweep，RST 延迟构造；TCP 半关闭与排队存活语义由回归测试保护。
- 普通 UDP 出网映射按客户端 `(src, sport)` 复用 socket（EIM），回包仅允许最近联系且未过期的 IP（ADF，允许该 IP 换端口）。每个 binding 最多保留 256 个对端 IP，LRU 淘汰后该 IP 的回包被过滤；回包 IP/端口取实际发送者。共享 DNS 继续使用独立的事务隔离路径。
- 隧道解帧保持 `{u32 len}{u8 type}{body}` 线格式，客户端/服务端使用 `BytesMut` 拆出完整帧，body 共享已接收存储；截断输入不消费，最大 body 和解帧缓冲上限保持。

### TCP byte-stream transport (P9)

On Linux the server prefers the kernel BBR controller on each newly accepted
H2 transport socket after TLS negotiates `h2`. It checks the registered and
permitted controllers, applies `TCP_CONGESTION` to that socket and reads
back the effective controller. If BBR is unavailable or disallowed, the
socket retains the host selection. `DODO_H2_TCP_CONGESTION=system` selects
that behavior explicitly. The application download stays on one CONNECT
stream with one target socket. This setting is independent of QUIC BBR.

The transport API now exposes deferred admission for IPv4-literal destinations.
H2 uses standard `CONNECT <IPv4>:<port>` (authority form, no scheme/path).
Pinned h3 0.0.8 adds scheme/path to CONNECT; until corrected upstream, H3 uses
the planned fallback `POST /dodo/v1/tcp?dst=<IPv4>:<port>` with
`content-type: application/octet-stream`. Both represent the same byte-stream
operation. A response is withheld until application admission; 502/refused,
502/timeout and 503 are available rejection statuses. The compatibility IP-stream accept API rejects these requests. Production
sessions use deferred admission after authentication and advertise `tcp_connect`
on H3/H2. Client `transport.tcp_mode: auto|connect|packet` selects the negotiated
path, requires support, or forces packet rollback. `dodo/0` stays packet-only.
Status `transport.tcp_mode` reports the active path when the pump is installed.

With `connect_host_v1` and TCP CONNECT enabled, the client can acknowledge a
local SYN and send initial DATA before HTTP admission completes. It checks
the HTTP status before delivering any response bytes. This operates inside
an authenticated session and does not require TLS early data.

For a known tunnel domain the client can answer DNS locally with a Fake-IP
and use `POST /dodo/v1/connect-host?host=<name>&port=<port>`. The server
reserves outbound capacity, resolves the name within three seconds and
checks every IPv4 candidate against the egress policy. All dial attempts
share another three seconds. Numeric destinations keep their original IP.
UDP and ICMP echo use a background A lookup and per-flow translation.
Unresolved synthetic destinations are dropped locally. Ordinary cached DNS
answers are fresh for 60 seconds and can be served during background
refresh until their age reaches 600 seconds. A session or policy change
cancels the refresh.

### Datagram transport (P4)

`IpCapsule` negotiates `capsule-protocol: ?1` on both the IP request and its
response. Its reliable DATA stream carries Capsules: type 0 has a context-zero
prefix followed by an IP packet; private type `0x2d0d0` carries a reliable IP
packet directly. Both type and length are QUIC varints. The body limit is 64 KiB.
UDP-mode servers advertise `udp_datagram`; clients select it with
`transport.udp_datagram: auto` (default), or preserve legacy framing with `off`.
Missing capabilities and dodo/0 retain the legacy path.

H3 requires peer H3_DATAGRAM SETTINGS and binds each datagram to the IP
request by its quarter stream ID. Context 0 carries an IP packet directly.
Closing a stream direction disables its datagrams. QUIC uses BBR by default
on both ends. Setting `DODO_QUIC_CONGESTION=cubic` selects CUBIC on that sender.

#### H3 burst admission

Both IP senders retry a temporarily blocked datagram on the same association.
Each association holds up to 16 originals of at most 1,500 bytes each. A single
worker yields to Quinn and retries in FIFO order at 1 ms intervals for at most
20 ms per original. Later datagrams cannot bypass the queue. Optional copies
yield to waiting originals. The reader and control streams keep progressing.
Only a rejection before any fragment was sent is retryable. Datagram overflow
and expiry drop the packet. Neither sends a second copy over the reliable
stream. Oversized packets retain the existing Capsule fallback. Closing the
send direction cancels pending retries.

The H3 diagnostic snapshot counts logical `original_attempts` once per packet.
`originals_admitted` counts Quinn admissions, including `burst_recovered`.
`burst_queued` is cumulative. `originals_blocked` counts final pressure
rejections including `burst_full` and `burst_expired`. `burst_cancelled` covers
teardown or a changed path limit. `pressure_buffer` and `pressure_pacing`
count pressure observations, including retries, so they are not loss rates.
`last_pressure_unix_ms` and `last_pressure_bytes` identify the last observation
without recording packet content. Server and client counters describe their
own sending directions.

#### Protected H3 datagrams

An IP Capsule request and its successful response must each carry a single
`dodo-udp-protection: ?1` header to enable context 1. Peers without the
extension use context 0. Both contexts can carry traffic on a negotiated
association. The client and server each start their own sequence at zero.

| Field after the quarter stream ID and context 1 | Encoding |
| --- | --- |
| Sequence and fragment flag | 8 bytes, big-endian. The high bit marks a fragment. The other 63 bits identify one original packet. |
| Whole packet | The IP packet immediately follows the sequence. |
| Fragment | Original IP length and fragment stride (2 bytes each, big-endian), fragment index (1 byte, zero-based), then bytes at `index × stride`. |

An IP packet up to 1,500 bytes can be split across the current QUIC path MTU.
This preserves the original UDP message and IP header. Larger packets that
exceed the available Datagram size follow the reliable Capsule path, subject
to the existing IPv4 DF/PMTU handling. The receiver suppresses duplicate
deliveries over a 1,024-sequence window and discards older sequences. It
accepts up to 16 partial packets and 64 KiB of reassembly data per association,
and expires incomplete assemblies after two seconds when processing traffic.

Recent QUIC data loss enables one optional copy of each protected packet,
enqueued six milliseconds after the original. It uses the same sequence and
fragment boundaries. The copy worker holds at most 32 pending entries plus
the current entry, skips stale copies after 20 ms and leaves queue space for
original traffic. During sustained loss this can nearly double the UDP payload
bytes submitted to QUIC. The receiver delivers each reconstructed original
once to the TUN or NAT.

#### UDP on the H2 pool

An H2 server with session authentication, UDP datapath and sufficient pool
capacity advertises `udp_pool_v1`. A client using Capsules and TCP CONNECT
can open one streaming `POST /dodo/v1/udp-pool` per eligible attached data
member when it has at least two data members. The request and its 200 response
carry `capsule-protocol: ?1`. An owner connection without an attachment cannot
open a UDP lane. Both directions carry type-0, context-0 IP Capsules.

Ordinary UDP traffic starts the lanes. A writer takes one packet from the
bounded group queue and releases the queue lock before waiting for H2 write
credit. The server shares one NAT across the owner's lanes. The same internal
UDP endpoint keeps its egress socket across destinations and member repairs.
Packets can arrive out of order across physical connections. Group shutdown
releases the NAT and its permits. DNS and ICMP use the main stream.

Without the shared-UDP extension, an H2 Capsule pool assigns each internal
UDP source address and port to one member across destinations. Its writers can
coalesce ready Capsules in batches bounded by 16 packets and 16 KiB, with a
single larger Capsule allowed on its own. Plain H2 packet framing retains the
single packet stream. See [pool capacity](datapath-capacity.md).
