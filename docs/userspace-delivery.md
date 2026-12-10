# Userspace delivery (Capture / Classify / Deliver)

Product split plane after ADR 0003. Complements [`helper-protocol.md`](helper-protocol.md) (privilege ops) and [`global-routes.md`](global-routes.md) (Capture install).

## Two planes

| Plane | Owner | What it does |
|-------|--------|----------------|
| **Capture** | helper netcfg | Few stable OS routes so *eligible* packets arrive on utun |
| **Delivery** | `dodo-client` | Per-flow outbound: DIRECT / TUNNEL / REJECT |

`tun_pump` classifies each L3 frame, then Delivers: TUNNEL (SNAT + `FRAME_TYPE_IP`, with a per-flow bi-stream for TCP and the main stream for other protocols), DIRECT (local relay), or REJECT.

PROXY admission is nonblocking. TCP opens and writes run in one owned worker per flow; the main stream has a separate writer. Full queues drop packets without waiting or falling TCP back to the main stream. Limits are negotiated up to 1008 flows (including pending opens), with 240 as the legacy-server fallback. Queue depths, shared PROXY/main packet budgets and QUIC windows support automatic resource sizing or manual upper bounds; see [datapath capacity](datapath-capacity.md). Budgets include packets being written, but exclude QUIC's internal buffers and frame-encoding copies. Pending opens time out after 10 seconds; the actual outgoing stream credit is still controlled by the peer. The server now supports up to 1024 bidi streams, including a 16-stream control/main reserve.

PROXY collection runs every 8 seconds under the TUN pump's lifetime, including when no packets arrive. It removes finished workers and reclaims FIN-bearing flows only after 120 seconds without activity in either direction. ACKs, retransmits, and payload all refresh activity; ordinary established flows are never reclaimed for idleness alone. Queued packets, packets still holding their send budget, and downstream packets awaiting TUN delivery prevent collection. Before aborting a silent FIN-bearing flow, collection queues an application RST through the TUN reply writer; a full or closed reply queue defers collection. At capacity, admission still drops new SYNs and never evicts a live flow.

At the flow cap, new SYNs are dropped for TCP retry; live flows are never evicted. FIN acknowledgements in both directions or a forwarded RST retire a flow. Stream failure closes both worker directions and attempts to reset the application via the bounded reply queue. Unknown non-SYN segments get a reset rather than being attached to a new server-side TCP relay. Queue drops use exponentially sampled logs (`PROXY packet dropped`, `PROXY flow cap`); the client control socket exposes effective limits through `get_status.datapath.capacity` and persisted preferences through `get_prefs.capacity`.

DIRECT admission is also nonblocking: TCP uses a bounded per-flow stack/byte-splice actor, and UDP uses one bounded sender/receiver actor per source endpoint. A slow destination cannot hold the shared TUN reader. TCP and UDP share a process-wide DIRECT socket allowance; its first resolved size remains fixed until process restart so reconnect generations cannot each allocate a new allowance. The reported per-connection capacity is a sizing result, not a live socket-usage counter. Connection-wide H2/TCP or QUIC congestion can still delay DNS. Real-path acceptance is listed in [`manual-acceptance.md`](manual-acceptance.md#proxy-慢流隔离).

```
App / kernel
    │  Capture (split-default, not per-A /32)
    ▼
  utun  ──► classify(flow)
              │
              ├─ TUNNEL → SNAT → QUIC → dodo-server egress
              ├─ DIRECT → client relay bound to en* → internet
              └─ REJECT → drop (+ optional ICMP later)
```

`dodo-ui` never sees helper JSON and never holds the TUN fd.

## Mode (unchanged names, new meaning when connected)

| Mode | Capture | Classifier default | Domain / GeoIP / CIDR |
|------|---------|--------------------|------------------------|
| `off` | none (clear split-default) | n/a | unused on the wire |
| `rule` | **same as global** | `default_outbound` (example / new install: **TUNNEL**) | first-match, then default |
| `global` | split-default + server exclude | TUNNEL | still applied as exceptions (DIRECT/REJECT) |

`off` is “connected-but-passthrough” only if we keep the QUIC session; product default is: `set_mode off` clears Capture like a soft disconnect of the data plane (session may stay). Implementation: clear Capture; do not read utun for Delivery.

Do **not** add a fourth Mode named “GeoIP”. GeoIP is a **Rule** kind plus the classifier’s fallback when no domain is known.

## Classifier

Input (first packet of a flow, then cached on the 5-tuple):

1. **Reserved** — utun p2p (`10.8.0.0/24`), loopback, link-local, multicast, RFC1918 dest, VPN server peer → **DIRECT** (userspace). Kernel bypass is a separate Capture step: only `ip-cidr` + outbound DIRECT (example includes `169.254.0.0/16`). More-specific TUNNEL/REJECT CIDRs stay on utun.
2. **Domain** — if the dest IP maps to a name (DNS cache or Fake-IP) → existing `RuleEngine::match_route` with `domain` set.
3. **Packet IP** — CIDR rules, then GeoIP (mmdb country of dest).
4. **Mode default** — `rule` → `default_outbound` (built-in example: TUNNEL + RFC1918/CN DIRECT); `global` → TUNNEL. Existing `~/.config/dodo-plus/rules.yaml` is not rewritten.

First-match order inside `RuleEngine` stays: domain suffix → domain-regex → CIDR → GeoIP → default ([`crates/dodo-core/src/rule.rs`](../crates/dodo-core/src/rule.rs)). The change is *when* we have `domain` / `country` on the packet path, not a new engine.

GeoIP DB: MaxMind `GeoLite2-Country.mmdb`. Path: `DODO_GEOIP_DB` or `~/.config/dodo-plus/GeoLite2-Country.mmdb` (`scripts/geoip-lookup.sh` uses the same default). Missing DB: skip GeoIP rules, log once; do not fail Connect.

With negotiated CONNECT and `delivery.sni_peek: true` (default), rule-mode TCP on ports 443/80 without DNS identity enters deferred egress when domain rules exist. Reserved/server destinations and known DNS mappings keep immediate routing; SSH and other server-first ports are never delayed. The local relay completes the handshake, collects at most 2 KiB for at most 300 ms, then selects DIRECT/TUNNEL/REJECT using visible TLS SNI. Timeout, incomplete/oversize Hello or non-TLS data uses the IP/GeoIP result. Peek bytes are forwarded unchanged and the flow never changes exits afterward. HTTP Host and QUIC Initial sniffing remain unsupported; ECH exposes only an outer public name, if any.

Set `delivery.sni_peek: false` to disable this behavior. Old peers, `dodo/0`, and forced packet mode retain first-packet routing and require DNS-stub identity for domain rules. `get_status.datapath.classify_no_domain` counts new SYNs without DNS identity.

Deferred flows intentionally receive local SYN-ACK before the remote target is admitted; a later connect failure produces RST. During Holding, an already-selected DIRECT flow continues. A new deferred flow can finish its local handshake, but selecting TUNNEL fails with RST without opening a direct socket. Pending and CONNECT TCP share a bounded local memory allowance; ordinary DIRECT has its own budget.

## DNS (orthogonal to Capture)

Hijack to `127.0.0.1:53` (product) or `:15353` (mock) **stays**. Roles:

| Role | Mechanism |
|------|-----------|
| Anti-pollution | stub answers; unknown names forwarded to a chosen upstream |
| Upstream pick | `resolve_dns_route` — domain Rule selects outbound DNS / `via_tunnel` |
| Domain identity | record `name → [A…]` (and Fake-IP `198.18.x → name`) for step 2 above |

DNS does **not** call `ensure_host_route` unless `DODO_DNS_PAVE=1` (legacy compat).

Fake-IP (`dodo-dns-stub --fake-ip`) is optional identity, not a second Capture mode. With full split-default Capture, Fake-IP is a handle so domain rules survive after the A record is hidden from the OS. App toolbox must reverse-map `198.18.x` before showing “probe dest”.

## DIRECT delivery (the hard seam)

A DIRECT packet cannot be written back onto the default route — that route *is* utun (loop). Delivery must egress on the **physical** iface (helper already detects default gateway / iface for server exclude).

Reuse the server pattern:

| Proto | Server today | Client DIRECT |
|-------|----------------|---------------|
| TCP | `dodo-server` `TcpRelay` (SYN → `TcpStream` → splice L3) | same relay; `TcpSocket::bind_device` / `IP_BOUND_IF` |
| UDP | `datapath` UDP socket + reply rebuild | UDP NAT table + bound socket; write replies to utun |
| ICMP echo | userspace echo | optional local echo or drop in U1 |

Client DIRECT UDP uses one interface-bound socket per original source IPv4 address
and UDP port. Different sources cannot overwrite each other's return mapping;
the same source reuses its egress port across destinations (including STUN and
peer probes). Socket admission is serialized by the TUN dispatcher. Reply
ownership and the allowed remote endpoint are recorded before sending.

Filtering is per remote IP **and** port: only recently contacted endpoints may
reply. There are at most 1024 source mappings and 256 remote endpoints per source.
At either cap, new admissions are dropped without clearing active mappings.
Both sends and accepted replies refresh activity; mappings and remote permissions
expire after 120 seconds idle. The dispatcher sweeps every 8 seconds, including
while waiting for TUN input, and on new mapping admission. A full shared DIRECT
reply queue drops UDP replies. Receivers belong to an owned task set; dropping
the pump cancels them and releases their sockets, without retaining the TUN.
Each new pump resolves its interface again; mappings do not migrate live between
interfaces. Failed binding never falls back to unbound egress.

This preserves a stable local mapping for ICE probing, but does not preserve the
application's original port or guarantee WebRTC connectivity. Unknown incoming
peer endpoints remain filtered until contacted, and upstream NAT behavior is
outside this relay's control. Kernel DIRECT CIDR bypass remains a separate path;
multicast/mDNS handling and IPv6 delivery are unchanged.

Server TUNNEL egress and client DIRECT share `dodo-core::TcpRelay`. Each admitted flow owns a smoltcp IPv4/TCP socket and an independently scheduled real egress socket (unbound vs bound-to-device). Admission is bounded and never waits for the target socket to write. The stack owns ACK/window/retransmission/reassembly and independent half-close state; the existing IP-frame tunnel protocol is unchanged.

Each TCP flow has fixed 256 KiB receive and send buffers, a 16-packet/64 KiB ingress limit, and two 8 KiB splice buffers. Reply output reserves a bounded channel slot before the stack emits a packet. Pending connects and cancelled actors retain their resource permits until their sockets and buffers are dropped. These limits trade peak single-flow throughput for a predictable memory footprint: a 256 KiB window alone permits about 12 Mbit/s at 177 ms RTT, before other congestion and scheduling limits. Larger windows require a corresponding change to the process memory reservation and measured load tests.

Flow table: 5-tuple, idle sweep. DIRECT established TCP idle is **30 minutes** (`DODO_TCP_IDLE_SECS`); a background 8s timer RST+ACKs the utun client then closes the flow. Server PROXY relays use the global TCP budget and do not expire established flows for idleness. `SO_KEEPALIVE` is on but does **not** refresh `last_activity`. Classify once per flow.

IPv6: drop or ignore in U1–U2 (utun may still deliver; do not Deliver).

## Capture install (helper)

When `connected && mode ∈ {rule, global}`:

1. Point-to-point IPv4 on utun (`10.8.0.2` → `10.8.0.1`, existing `DODO_TUN_LOCAL` / `DODO_TUN_PEER`)
2. utun MTU 1380 (`DODO_TUN_MTU`; passed on `create_tun`)
3. `-host <server>` via physical gateway
4. DIRECT `ip-cidr` via that gateway (`bypass:<cidr>` bookkeeping only)
5. Overlapping TUNNEL/REJECT CIDRs via utun (`tun-cidr:<cidr>`)
6. `0.0.0.0/1` + `128.0.0.0/1` via utun
7. DNS hijack → `127.0.0.1` (existing `--apply-netcfg` product default)

When `mode=off` or disconnect: `clear_global_routes` + `reset_netcfg` as today.

`sync_global_routes` today is `mode == Global` only — change the predicate to `mode != Off`.

## Privilege / App

Unchanged topology (ADR 0001). First Connect installs LaunchDaemons via `dodo-ui` (`crates/dodo-ui/src/daemon.rs`):

- `--apply-netcfg` is enabled on real desktop VPN paths (DNS hijack + server exclude).
- Per-A `--control-sock` route paving stays off unless `DODO_DNS_PAVE=1` is set explicitly.
- Fake-IP remains off by default unless `DODO_FAKE_IP=1` is set.

## Compat knobs

| Knob | Default | Meaning |
|------|---------|---------|
| `DODO_DNS_PAVE` | off | Restore per-A `/32` pave (debug / bisect) |
| `DODO_GEOIP_DB` | `~/.config/dodo-plus/GeoLite2-Country.mmdb` | Country mmdb |
| `DODO_APPLY_NETCFG` | on (App) | DNS hijack + Capture prerequisites |
| `DODO_MOCK_TUN` | off | mock0; Delivery still classifies, DIRECT is bookkeeping / userspace sockets |
| `DODO_QUIC_STREAM_WINDOW` | 4 MiB | Quinn stream / send window both ends |
| `DODO_TUN_MTU` | 1380 | utun MTU; inner TCP MSS = MTU − 40 |
| `DODO_TCP_WSCALE` | 8 | Crafted diagnostic SYN option (`0` disables); relay SYN-ACK scaling is negotiated by smoltcp from its actual receive buffer |
| `DODO_PER_FLOW_STREAM` | on | TUNNEL TCP: one QUIC bi-stream per 5-tuple. `0` disables PROXY TCP and attempts RST; debug only, no shared-stream fallback. |
| `DODO_TCP_IDLE_SECS` | 1800 | Established userspace TCP idle before RST (client DIRECT only). `0` = never |

## Non-goals (this program)

- IPv6 Delivery
- Process-name / UID rules
- Full SNI/QUIC sniff in U1 (U3+)
- Network Extension packet path (still stub, ADR 0001)
- Linux shell TUN wiring (same classifier when that shell exists)
- Replacing QUIC / inventing wire crypto
