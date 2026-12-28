# Datapath capacity

Client `capacity.tcp_channels` is null for automatic sizing or an integer 1–64, excluding one reserved DNS/control connection. Automatic mode establishes up to four fixed data members. Without elastic sharing, an H2 session that negotiates UDP Capsules and measures at least 200 ms for the control PING exchange targets up to eight. This exchange includes stream opening and takes roughly two network round trips on an idle connection. Server `capacity.max_tcp_channels` accepts 0–64 (default 16, with 0 disabling pooling). Peer capacity, local file descriptors, memory, receive windows and `--max-clients` constrain the actual ceiling. Explicit values exceeding peer or local capacity are rejected. Physical TCP sockets and logical sessions have separate admission limits, and members share the existing stream allowance. See [ADR 0006](adr/0006-tcp-connection-group.md) and [transport protocol](transport-protocol.md).

With UDP Capsules and TCP CONNECT enabled, pools of four or more members leave the first data member available for the preferred first CONNECT stream without competing ordinary UDP traffic. With negotiated `udp_pool_v1`, ready data members share one bounded UDP queue and one NAT per authenticated group. The group reservation covers its reply queue and first active lane. Each additional active lane acquires another process stream permit. For older Capsule peers each UDP endpoint stays on a stable data member. Each such shard reserves up to eight packet slots and can borrow from the remaining queue budget. Both modes count queued and in-flight packets toward the same cap. TCP CONNECT can use every data member.

The implementation ceiling is **1024 concurrent QUIC bidirectional streams per connection**, with **1008 PROXY TCP flow slots** and 16 slots reserved for the main tunnel, authentication and control. This is an admission ceiling, not a throughput guarantee. Active and pending-open flows both count. QUIC still enforces the peer's actual stream credit.

## Four active clients, eight authenticated sessions

The default `--max-clients 8` policy counts authenticated owners across H2 and QUIC. Attached data sockets never add users. The ninth distinct login is rejected. Reconnecting with the same account still replaces the old session. Explicit values other than eight retain static pool sizing.

When both endpoints support `pool_fair_v1`, automatic H2 CONNECT uses four fixed members and adds TCP-only connections when local and server resources allow. The target is `floor(32 / max(4, online))`, capped by the configured channel limit. Manual channel counts and older clients use the fixed pool contract. Control/DNS and UDP lanes stay on their original paths. Inspect `get_status.transport.data_channels` for the live count and `datapath.capacity.tcp_channels` for the fixed member count.

| Authenticated owners | Target data channels per automatic H2 pool | CONNECT admission per owner with 1214 global slots |
|---:|---:|---:|
| 1–4 | 8 | May borrow unused slots, subject to the negotiated stream ceiling |
| 5 | 6 | 242 |
| 6 | 5 | 202 |
| 7 | 4 | 173 |
| 8 | 4 | 151 |

From the fifth owner onward, new CONNECT and ConnectHost attempts share a per-owner ceiling of `max(1, floor(max_tcp_connections / online))`. Pending and active connections count across the control socket and all attached or draining members. Over-quota owners keep existing streams. The next attempt sees the latest owner count. Global TCP, socket and memory permits can still run out first. These are admission limits, with no per-user bandwidth guarantee. UDP NAT and legacy packet traffic keep their shared process budgets.

For a 1055 MiB server with 42 standard transport slots, 40 cover the eight control connections and their four fixed members each. Two slots provide rotation headroom. Extra members beyond the static share exchange their handshake reservations for spare FDs and whole packet-stream memory permits. A 4.625 MiB H2 connection borrows six 896 KiB permits, including while it drains. Sixteen extras leave 54 of the 150 packet-stream reservations for other uses. Growth can fail under pressure without disturbing the fixed pool. A host whose static pool already supports eight channels uses its normal transport reservations.

## Client settings

Settings → Connection capacity and buffers supports an automatic or manual upper bound for each field. Empty inputs select automatic sizing. Save persists to `~/.config/dodo-plus/prefs.json` (`DODO_STATE_DIR` overrides the directory); changes take effect on the **next connection**, including automatic reconnection. The panel shows the current connection's effective values, server allowance and local flow ceiling separately from saved preferences.

| `capacity` field | Manual range | Automatic value before resource/peer clamps |
|---|---:|---:|
| `proxy_flows` | 1–1008 | 1008 |
| `proxy_queue_packets` | 1–256 packets per flow | 64 |
| `proxy_budget_mib` | 1–128 MiB, shared across PROXY flows | RAM / 128, clamped to 4–64 MiB |
| `main_queue_packets` | 1–1024 packets | 256 |
| `main_budget_mib` | 1–16 MiB | 1 MiB |
| `stream_window_kib` | 64–16384 KiB | 8192 KiB at ≥4 GiB, otherwise 4096 KiB |
| `connection_window_mib` | 1–64 MiB | 32 MiB at ≥4 GiB, otherwise 16 MiB |

Every process uses one conservative admission envelope of **half of detected RAM**. Physical transports and outbound socket owners each receive three eighths of that envelope. Datapath streams and packet queues receive the remaining quarter. Android caps the sizing input at 1 GiB. The other half of RAM is left for process baseline, allocators, authentication and kernel socket memory. These are fixed startup/connection sizing estimates, not measurements of free memory or a hard RSS guarantee. RAM detection respects readable Linux cgroup limits and uses physical memory on macOS; detection failure uses 512 MiB.

Each transport reserves its receive window, 256 KiB of base state and an estimated 1 KiB of slot metadata per allowed stream. Server H2 connections also reserve a short-DATA budget of 32 KiB–2 MiB. Their per-stream send buffers are charged to the CONNECT or packet stream. QUIC reserves a matching send window, two 1 MiB datagram buffers and 160 KiB for packet copies and reassembly. Clients use the larger QUIC estimate for either transport. The server acquires both a physical slot and the protocol-specific byte reservation before each handshake. TLS/TCP retains its slot through actual driver/socket shutdown and GOAWAY flushing. QUIC's shared endpoint may retain internal closing/draining protocol state after the application session exits; this residual state uses the unallocated headroom and is outside the application reservation lifetime. The policy does not claim a hard bound on Quinn-internal or kernel memory. Windows may be reduced below the requested setting to fit configured logical owners plus two handshake slots. `--max-clients` remains an upper bound; tiny machines can admit fewer owners when even minimum reservations cannot fit. Pool members are charged as physical connections too.

Client PROXY/main byte budgets are further clamped to one quarter/one eighth of the stream partition. The rest admits PROXY workers at 384 KiB each, intersected with saved preferences and the server allowance. Packet byte permits remain held through I/O. The DIRECT reply queue is capped at 32 maximum-size IP packets (and reduced further on tiny machines); its worst-case bytes are removed from the outbound partition before allocating socket slots. All DIRECT TCP and UDP endpoints share a process-wide socket pool, including pending connects and cancellation/draining across reconnect generations. Each socket owner reserves 1 MiB, covering bounded TCP actor buffers, UDP receive/rebuild state and task metadata. FD sizing leaves capacity for up to 65 physical control/data transports. Healthy admitted flows are preserved when a new owner cannot acquire a permit.

## Server settings and shared admission

The optional server-profile `capacity` section retains the existing fields and manual ranges. They are upper bounds on the resolved policy:

```yaml
capacity:
  max_bidi_streams: 1024       # 17–1024 per physical connection
  max_tcp_connections: 4096   # 1–16384 TCP sockets across the process
  reply_queue_packets: 64    # 1–1024 per tunnel stream, reduced by RAM sizing
  stream_window_kib: 4096    # 64–16384
  connection_window_mib: 16  # 1–64
```

The TCP ceiling remains independent of the shared outbound ceiling: every TCP attempt acquires both a TCP permit and a shared socket permit before spawning/dialing. Ordinary UDP uses one endpoint-independent binding per client `(src, sport)`, regardless of destination count. Each binding tracks at most 256 contacted destination IPs in an LRU for address-dependent reply filtering; changing the remote port does not consume another socket. UDP, including each resolver's separately shared DNS socket, acquires from that same outbound pool before opening a socket. A socket's permits stay with its actual owner until the last task/in-flight reference drops, rather than being returned when a map entry disappears. No live flow is evicted to admit another.

Server CONNECT reserves 160 KiB for two 32 KiB splice buffers, up to 64 KiB of H2 send staging and 32 KiB of adapter and task state. UDP NAT sockets reserve 128 KiB each. Legacy TCP owners reserve 1 MiB each. DNS pending transactions have a separate finite process pool, reserving 1 KiB each from up to one eighth of the outbound partition (at most 8192 transactions); these bytes are deducted before sizing socket slots. Each resolver also has its own pending cap. Exhaustion rejects the new request without overwriting an existing transaction or waiting indefinitely.

A tunnel stream acquires a process-wide memory reservation before allocating relay/queue state. The reservation is **384 KiB + effective reply depth × 64 KiB**, covering bounded frame decoding, per-stream working/staging buffers and maximum-size queued IP packets. Effective reply depth targets a fair share for requested streams, with an automatic floor of eight packets; smaller explicit settings stay smaller. If the global stream reservation is exhausted, only the new stream fails. Packet-count limits therefore also impose a conservative aggregate byte bound, including full-size UDP packets. Malformed incomplete framing cannot grow a decoder past its reserved maximum-frame buffer.

CONNECT admission is bounded by the bidi and TCP ceilings. Legacy packet flows also consume the global stream pool. Both paths share the socket and weighted outbound memory pools. With sufficient FDs, an automatic 1 GiB server configured for eight clients fits four H2 data channels per client plus control connections and two handshake slots, with at least 2 MiB per receive window. Larger requests do not multiply these pools per peer, stream or physical pool member. Startup logs report effective stream/socket/DNS/physical counts, queue depth and reservation sizes.

The FD envelope remains `floor(FD soft limit × 0.8) − currently open FDs − 64`. Physical transports are reserved first; outbound sockets use the remaining envelope and their own memory partition. Negative headroom saturates to zero, and insufficient startup/connection capacity fails explicitly. No OS limit is raised automatically.

Explicit server YAML wins over legacy environment settings. If the corresponding field is omitted, `DODO_QUIC_MAX_BIDI` and `DODO_QUIC_STREAM_WINDOW` remain fallback overrides. A saved client stream-window preference wins over `DODO_QUIC_STREAM_WINDOW`. New deployment settings should use the profile/UI.

## Wire compatibility

The existing first PING stream returns:

```text
PONG <same-token>
CAPACITY {"version":1,"max_bidi_streams":1024,"max_proxy_flows":1008}
```

Old clients already accept the PONG token with trailing content. New clients verify the exact token and use the optional capacity line; absent capacity falls back to **240 PROXY flows / assumed 256 bidi streams**. A custom old server with lower transport credit can still stall opens; the existing 10-second open timeout applies. Malformed declarations and unsupported declared versions fail the handshake rather than accepting untrusted limits. Authentication still follows PING; no extra negotiation stream is introduced.

## Conservative collection

Every 8 seconds, the client removes finished workers. FIN-bearing flows become eligible only after **120 seconds with no packets in either direction**. ACKs, retransmissions and payload reset that timer. Any queued packet, send still holding its byte budget, or downstream packet awaiting TUN delivery prevents collection. A reset must fit in the TUN reply queue before the worker is aborted; otherwise collection is deferred.

Ordinary established PROXY flows are **never collected merely for being idle**. There is no `DODO_PROXY_IDLE_SECS` setting. At the client flow ceiling, new SYNs are dropped for retry and existing live flows are preserved; there is no LRU eviction. DIRECT retains its separate existing relay policy.

## Verification

```sh
cargo test -p dodo-core -p dodo-client -p dodo-server -p dodo-bridge
cargo build -p dodo-client -p dodo-server
python3 scripts/verify-capacity.py
python3 scripts/verify-tls-tcp.py --fair  # nine loopback clients, no TUN or helper
# Optional full TCP egress acceptance; needs nofile >=4096:
cargo test -p dodo-server tcp_egress_at_1008_live_streams -- --ignored
```

Tests exercise 1008 live QUIC echo tunnels with an additional reserved stream, admission at 1008/1009, legacy PONG fallback, resource clamps, shared TCP budget release, conservative GC under backpressure and inactivity, and real-process save/reconnect/restart/UDP echo. The optional TCP acceptance test opens 1008 concurrent real TCP egress sockets over separate QUIC streams and checks an application echo through every one. The process verifier needs enough local FD/memory headroom for its full-capacity case, then separately launches a server under an FD limit of 256. It uses loopback and isolated state without a helper or TUN. This does not establish sustained WAN throughput or simultaneous bulk-transfer performance.

Small cgroup/FD tests must assert the resolved resource policy rather than assume the former RAM/512 KiB flow count. Container limits must be readable at the cgroup paths described above.
