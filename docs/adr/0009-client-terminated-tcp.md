# ADR 0009: terminate tunnel TCP at the client

Status: implemented behind negotiated `tcp_connect`; performance and full
semantic acceptance remain in progress. Date: 2026-11-11.

Application TCP previously crossed the reliable tunnel as IP packets and was
terminated by server smoltcp. This duplicates retransmission/congestion control
and exposes the inner TCP window to WAN RTT. H2 suffers nested TCP recovery.

The client now owns a separate bounded TcpRelay for tunnel TCP. Its TunnelOpener
uses SessionSlot to open an HTTP byte stream only after remote admission. DIRECT
retains its separate relay and budget. Clearing/replacing a session cancels old
byte IO; the persistent tunnel relay can send application RST during Holding.
New SYNs while Holding are rejected. Connections do not migrate across sessions.

H2 uses standard CONNECT with IPv4-literal authority. h3 0.0.8's request encoder
inserts scheme/path for CONNECT, so H3 uses the plan's allowed temporary
`POST /dodo/v1/tcp?dst=<IPv4>:<port>` fallback. Request parsing rejects domains
and IPv6. The public transport operation is the same; no standard-H3-CONNECT
claim is made for this fallback encoding.

Server response headers remain pending until destination validation, shared
TCP/socket/stream-memory admission and a successful target connect (3s limit).
Refusal/timeout returns 502; exhausted admission returns 503. A 200 response
precedes the local SYN-ACK. Two 16 KiB splice buffers propagate backpressure.
FIN is directional. Errors and cancellation reset the HTTP stream and close
the target abortively; only complete bidirectional EOF disarms reset guards.

Client IO owns pending futures, with 16 KiB read staging and at most one 16 KiB
accepted write. There are no detached forwarding tasks. TcpRelay flushes an
accepted write when its splice buffer empties, preserving interactive requests
without FIN. Session cancellation wakes reads and writes. Local smoltcp memory
is reserved from the stream partition (1 MiB per flow); DIRECT cannot spend it.
Server admission still uses the conservative legacy reservation until mixed
packet/CONNECT capacity accounting is completed.

`transport.tcp_mode` is `auto` by default: only peers advertising `tcp_connect`
on H3/H2 enable the new path. `packet` forces the legacy path for rollback;
`connect` requires support and otherwise fails explicitly. `dodo/0` remains
packet-only. Legacy packet support is retained for the compatibility window.
