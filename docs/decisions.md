# Architecture decisions (index)

## Platform decisions

| ID | Topic | Verdict |
|----|-------|---------|
| D1 | Own VPN platform | Yes — QUIC/HTTP/3 + TLS-TCP server + clients |
| D2 | Stack | Pure Rust workspace (core, transport, bridge, client, server, helper, dns-stub, bench, desktop UI) |
| D3 | Desktop Connect clients | Native [`oxiview`](https://github.com/oxiview/oxiview) (`.oxi` declarative modules + Linear Precision `theme.toml` in `crates/dodo-ui`, governed by [`DESIGN.md`](../DESIGN.md)), talking directly to `dodo-client`'s control channel — ✅ **macOS Connect Client** shipped; **Windows Connect Client** design locked (Win32/D3D12 + `DodoPlusService` + Wintun + dynamic WFP, [`docs/windows-client.md`](windows-client.md), ADR 0011) |
| D4 | Mobile App UI & Connect clients | Mobile UI governed by [`DESIGN_APP.md`](../DESIGN_APP.md) (OpenVPN Connect paradigm, Stitch `projects/13699528872484726557`, shared across Android/iOS/mobile); ✅ **Android Connect Client** (`Android 16+ minSdk 36` & `HarmonyOS 7.0+` via DroiTong) shipped via Jetpack Compose + `crates/dodo-mobile` UniFFI ([`docs/android-client.md`](android-client.md)); **iOS Connect Client** (`NEPacketTunnelProvider` + SwiftUI + `dodo-mobile` UniFFI) planned next |

## ADRs (in-repo)

| ID | Topic | Verdict | Doc |
|----|--------|---------|-----|
| ADR 0001 | Privilege split (UI / client / helper) | Implemented; LaunchDaemon install available | [`docs/adr/0001-privilege-split.md`](adr/0001-privilege-split.md) · [`docs/macos-launchdaemon.md`](macos-launchdaemon.md) |
| ADR 0002 | Residual cleanup & single-instance | flock/pidfile + `--replace` + cleanup script | [`docs/adr/0002-residual-cleanup.md`](adr/0002-residual-cleanup.md) |
| ADR 0003 | Capture on utun, Delivery in userspace | Classify DIRECT/TUNNEL in client; DNS does not pave `/32` | [`docs/adr/0003-userspace-delivery.md`](adr/0003-userspace-delivery.md) · [`docs/userspace-delivery.md`](userspace-delivery.md) |
| ADR 0004 | Negotiated datapath capacity | Resource-bounded admission; preserve live flows | [`docs/adr/0004-negotiated-datapath-capacity.md`](adr/0004-negotiated-datapath-capacity.md) · [`docs/datapath-capacity.md`](datapath-capacity.md) |
| ADR 0005 | QUIC + TCP/TLS transport | Manual QUIC/TLS-TCP implemented (M1); automatic fallback planned (M2) | [`docs/adr/0005-dual-transport-fallback.md`](adr/0005-dual-transport-fallback.md) |
| ADR 0006 | Multi-channel TCP/H2 connection group | Implemented (1 reserved control/DNS + 1–64 data channels per session) | [`docs/adr/0006-tcp-connection-group.md`](adr/0006-tcp-connection-group.md) |
| ADR 0007 | Holding kill-switch across reconnects | Implemented; retains Capture & fails DNS closed while reconnecting | [`docs/adr/0007-kill-switch.md`](adr/0007-kill-switch.md) |
| ADR 0008 | HTTP semantic transport | HTTP/3 over QUIC default; HTTP/2 over TLS-TCP optional | [`docs/adr/0008-http-semantic-transport.md`](adr/0008-http-semantic-transport.md) · [`docs/transport-protocol.md`](transport-protocol.md) |
| ADR 0009 | Client-terminated tunnel TCP | Implemented behind negotiated `tcp_connect` (`TcpRelay` + HTTP `CONNECT` splice) | [`docs/adr/0009-client-terminated-tcp.md`](adr/0009-client-terminated-tcp.md) |
| ADR 0010 | Android client architecture & non-root adaptations | Implemented (`VpnService` RawL3 + `protect(fd)` + in-TUN DNS + `IP_RECVERR` + UniFFI 16 KB APK) | [`docs/adr/0010-android-client-architecture.md`](adr/0010-android-client-architecture.md) · [`docs/android-client.md`](android-client.md) |
| ADR 0011 | Windows client architecture, service & WFP/Wintun datapath | Accepted (design locked: dual-mode service + Named Pipe + WHQL Wintun + `IP_UNICAST_IF` + in-TUN DNS + dynamic WFP) | [`docs/adr/0011-windows-client-architecture.md`](adr/0011-windows-client-architecture.md) · [`docs/windows-client.md`](windows-client.md) |

## Workspace layout

```
dodo-plus/
├── README.md                 # English guide & source build instructions
├── README_ZH.md              # Simplified Chinese guide & source build instructions
├── AGENTS.md                 # Agent routing rules (DESIGN.md vs DESIGN_APP.md) & invariants
├── CONTEXT.md                # Domain context & ubiquitous language
├── DESIGN.md                 # Desktop-only Linear Precision UI specification (oxiview)
├── DESIGN_APP.md             # Mobile-only App UI specification (Android / iOS / Stitch)
├── LICENSE                   # MIT + NO CLAUDE License (MITNC-1.0)
├── docs/
│   ├── decisions.md          # this file
│   ├── android-client.md     # Android 16+ & HarmonyOS 7.0+ (DroiTong) client design
│   ├── windows-client.md     # Windows 10/11 desktop client & WFP/Wintun service design
│   ├── helper-protocol.md    # privileged helper IPC schema
│   └── adr/                  # Architecture Decision Records (0001–0011)
├── crates/
│   ├── dodo-core/            # rules + cloud-rules + profile + TLS/QUIC + userspace relays
│   ├── dodo-bridge/          # control-socket, helper IPC, shared rules & diagnostics redaction
│   ├── dodo-transport/       # HTTP/3 (QUIC) and HTTP/2 (TLS-TCP) transport framing
│   ├── dodo-server/          # tunnel server binary
│   ├── dodo-client/          # client runtime daemon + Unix control socket + embedded mobile pump
│   ├── dodo-mobile/          # UniFFI cdylib/rlib bridging mobile shells to embedded client
│   ├── dodo-helper/          # privileged TUN / route / DNS helper
│   ├── dodo-dns-stub/        # local Fake-IP & outbound-aware DNS stub
│   ├── dodo-ui/              # native oxiview (.oxi) desktop UI (`dodo-plus`)
│   └── dodo-bench/           # rootless socketpair datapath load generator
├── android/                  # Kotlin + Jetpack Compose Android 16+ / HarmonyOS DroiTong client
├── deploy/                   # macOS LaunchDaemons, Linux systemd & Docker configs
└── Cargo.toml                # workspace manifest
```
