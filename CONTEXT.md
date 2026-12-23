# Dodo Plus — Domain & Product Context

VPN / split-routing platform built end-to-end in Rust.

## Locked decisions

| Area | Decision |
|------|----------|
| Product | Own tunnel platform (server + multi-client), not "bind to external OpenVPN utun" |
| Data plane | **HTTP/3 over QUIC** by default (legacy dodo/0 fallback); optional **TLS 1.3 / HTTP/2 / TCP**, manually selected in M1 (ADR 0005) |
| Language | **Rust** for core (tunnel, routing engine, server) and desktop UI |
| Routing product | **IP / domain / GeoIP** split — partial direct, partial egress, with optional post-auth **cloud-synced shared rules** (`sync-cloud: true\|false`, `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / tunnel-safe `IP-CIDR`) |
| Split plane | **Capture** on utun + **Delivery** in `dodo-client` (ADR 0003). Not DNS→`/32` pave |
| Desktop UI | Native **Rust + `oxiview`** (`.oxi` declarative views + Linear Precision `theme.toml`, governed by [`DESIGN.md`](DESIGN.md)), communicating directly with `dodo-client` over the local control channel (✅ **macOS Connect Client** shipped; **Windows Connect Client** design locked via Win32/D3D12 `oxiview` + `DodoPlusService` + Named Pipe + WHQL Wintun + dynamic WFP — [`docs/windows-client.md`](docs/windows-client.md), [`docs/adr/0011-windows-client-architecture.md`](docs/adr/0011-windows-client-architecture.md)) |
| Android / HarmonyOS / iOS UI | **Mobile App Design System ([`DESIGN_APP.md`](DESIGN_APP.md), Stitch `projects/13699528872484726557`)**: OpenVPN Connect mobile paradigm; ✅ **Android Connect Client** (**Android 16+ API 36** & **HarmonyOS 7.0+ via DroiTong / 卓易通**) shipped via Kotlin + Jetpack Compose + in-process `crates/dodo-mobile` UniFFI ([`docs/android-client.md`](docs/android-client.md), [`docs/adr/0010-android-client-architecture.md`](docs/adr/0010-android-client-architecture.md)); **iOS Connect Client** (`NEPacketTunnelProvider` + SwiftUI + `dodo-mobile` UniFFI) planned next |
| **Server deploy** | Production: **AlmaLinux 9 x86_64** and/or **Debian-series**; local CI/dev via **Docker** — see [`docs/deploy-server.md`](docs/deploy-server.md), `./scripts/verify-p3-docker.sh` |
| Residual cleanup | `--replace` + flock/pidfile; `./scripts/cleanup-dodo-plus.sh`; [`docs/adr/0002-residual-cleanup.md`](docs/adr/0002-residual-cleanup.md) |

## Non-goals (near term)

- Inventing a bespoke wire crypto protocol (use QUIC/TLS)
- macOS App Store sandboxed Network Extension distribution (macOS Desktop uses LaunchDaemon helper/daemon; Network Extension `NEPacketTunnelProvider` is targeted for the upcoming **iOS Connect Client**)
- Native HarmonyOS (`ArkTS` / `VpnExtensionAbility`) client (Android APK runs on HarmonyOS 7.0+ via DroiTong container first)

## Ubiquitous language

| Term | Meaning |
|------|---------|
| Core | Rust library: transport session + rule engine + outbound selection |
| Control socket | JSON-line local control channel served by `dodo-client` (Unix `/tmp/dodo-plus-client.sock` on macOS/Linux; Named Pipe `\\.\pipe\dodo-plus-client` on Windows) consumed directly by `dodo-ui` (`dodo_bridge::control`) |
| Desktop UI | Unprivileged `dodo-ui` (`dodo-plus`) native `oxiview` window process |
| Netcfg / Helper | Privileged process for TUN, Capture routes, DNS hijack; companion LaunchDaemon may own `:53` dns-stub |
| Rule | Match on IP/CIDR, domain, GeoIP → outbound (DIRECT / TUNNEL / REJECT) |
| Mode | off / rule / global — when connected, rule and global both **Capture**; classifier default differs |
| Capture | Few stable OS routes that put eligible packets on utun (split-default + server exclude). _Avoid_: "pave", per-A host routes as the product plane |
| Delivery | Userspace decision + send path for a flow (DIRECT local relay / TUNNEL via selected transport / REJECT). _Avoid_: "GeoIP mode" |
| TransportMode | quic / tls_tcp; independent of routing Mode. Automatic selection is planned for M2 |
| Session | One authenticated owner connection, optionally with attached TCP data members; registry cleanup checks the owner instance |
| TCP data channels | User-selected physical TCP data connections, bounded by the server; exclude the reserved DNS/control connection |
| Flow | 5-tuple the classifier remembers after the first packet |
| Fake-IP | Synthetic `198.18/15` address from the DNS stub used as a domain handle, not a Mode |
