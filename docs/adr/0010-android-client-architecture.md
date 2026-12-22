# ADR 0010: Android client architecture and non-root sandbox adaptations

**Status:** Accepted (design locked; implementation pending)  
**Date:** 2026-12-22  
**Design specification:** [`docs/android-client.md`](../android-client.md)

## Context

Dodo Plus delivers a pure-Rust macOS desktop client (`dodo-ui` + `dodo-client` + root `dodo-helper` and `:53` `dodo-dns-stub` LaunchDaemons, ADR 0001). We now expand client support to **Android 16+ (`minSdk = 36`, `targetSdk = 36`)** and **HarmonyOS 7.0+ via DroiTong (卓易通)** without requiring root privileges, while preserving 100% of `dodo-client`'s dual-transport (HTTP/3 QUIC + pooled HTTP/2 TLS-TCP), userspace split delivery (ADR 0003 / ADR 0009), bounded capacity negotiation (ADR 0004), `Holding` kill-switch (ADR 0007), outbound-aware DNS, and black-box diagnostics.

Unlike macOS:
1. Third-party Android apps run in an unprivileged SELinux sandbox (`untrusted_app`) without `CAP_NET_RAW`, `SO_BINDTODEVICE`, `/sbin/route`, `tcpdump`, or `:53` port binding; VPN capture is mediated exclusively through `android.net.VpnService` (`IFF_TUN | IFF_NO_PI` raw L3 fd + `VpnService.protect(fd)`).
2. `oxiview 0.0.1-alpha.2` targets desktop/headless backends only, and desktop workstation tables do not fit mobile ergonomics. Mobile interaction follows an **OpenVPN Connect (Android/iOS)** multi-profile paradigm, with concrete visual layouts designed independently via **Stitch**.
3. Running inside HarmonyOS 7.0+ **DroiTong (卓易通)** imposes container-virtualized networking, no Google Play Services (GMS), and software-backed Keystore environments.

## Decision

### 1. Single-process embedded runtime via `crates/dodo-mobile` (UniFFI)

- The Android app (`app.dodoplus`, top-level `android/`) runs its Jetpack Compose UI and `DodoVpnService` (`foregroundServiceType="specialUse"`) in **one process**, loading `libdodo_mobile.so` (`crates/dodo-mobile`) via **UniFFI**.
- Pure non-UI logic currently in `dodo-ui` (`rules.rs` Clash/Dodo YAML mapper and `diagnostics.rs` redacted bundle assembler) moves down into `dodo-bridge` so desktop and mobile share a single implementation.
- Targets **64-bit ABIs only** (`arm64-v8a`, `x86_64`) compiled with mandatory Android 16 **16 KB ELF page alignment** (`-Wl,-z,max-page-size=16384`) and zero GMS dependencies.
- UI screens consume a headless `DodoVpnRepository` (`StateFlow` + suspending actions) managing a multi-profile `.dodo.yaml` store (`ProfileStore`) and AES-GCM `KeystoreCredentialVault` (hardware-preferred with automatic software Keystore fallback for DroiTong).

### 2. Raw-L3 TUN, `SocketProtector`, native `excludeRoute`, and `Mode::Off`

- `dodo-client::tun_io` adds `TunFraming::RawL3` (0-byte header) alongside macOS `TunFraming::BsdAfHeader` (4-byte BSD AF header).
- `dodo-core` defines `SocketProtector` (`VpnService.protect(fd)`), applied before `connect`/I/O on every outside socket: QUIC `UdpSocket`, pooled H2 `TcpSocket`s (`dodo-transport::dial_h2`), `TcpRelay` (`TcpEgress::Protected`), `DirectUdp`, direct DNS lookups, and outside diagnostic probes.
- Direct `ip-cidr` kernel bypass uses native API 36 `VpnService.Builder.excludeRoute(IpPrefix)` (re-adding overlapping `TUNNEL`/`REJECT` subnets), while dynamically avoiding underlying/DroiTong subnet collisions and guaranteeing the TUN `/30` subnet (including virtual DNS peer IP) and Fake-IP `198.18.0.0/15` are never excluded from TUN. IPv6 leak protection routes `::/0` into TUN and drops IPv6 frames in `tun_pump`.
- Switching to `Mode::Off` (`直连`) while connected **closes/releases the `VpnService` TUN fd** so traffic takes native kernel direct routing with zero background forwarding battery cost, re-establishing TUN immediately upon returning to `Rule` or `Global`.

### 3. In-TUN virtual DNS (replacing `:53` daemon)

- `dodo-dns-stub`'s wire parser, `Zone`, Fake-IP (`198.18.0.0/15`), and `NODATA` SOA builders are exposed as a library and embedded directly inside `tun_pump`.
- `VpnService.Builder.addDnsServer(tun_peer_ip)` steers system DNS into TUN; `tun_pump` intercepts `<tun_peer_ip>:53` (UDP/TCP) in memory and immediately sends TCP RST to `<tun_peer_ip>:853` so opportunistic Android Private DNS falls back to `:53` without delay (surfacing a UI banner if user-configured Strict Private DNS is active).
- Underlying `NOT_VPN` `NetworkCallback` supplies physical `LinkProperties.dnsServers` (falling back to protected `223.5.5.5:53` / `119.29.29.29:53` if DroiTong returns empty/unreachable container resolvers) and triggers immediate 0ms `Holding` reconnect on Wi-Fi ↔ cellular handovers without waiting for the 44s desktop stall timer.

### 4. Approved non-root trimmings & mobile V1 additions

- **Trimmed with unprivileged replacements:**
  1. **Root `tcpdump` ICMP observer (`ObserveIcmp`)** → replaced by unprivileged `IP_RECVERR` (`MSG_ERRQUEUE`) on the QUIC `UdpSocket` to record kernel ICMP Type 3 errors and next-hop MTU into `flight_recorder`.
  2. **Host shell network commands (`scutil`, `arp`, `netstat`, gateway `ping`) & `helper::GetNetcfg`** → replaced by structured `ConnectivityManager` snapshots, active `DodoVpnService` TUN/route/app-filter snapshots, and `/proc/self/status`, keeping protected `direct_tcp` and `tls_h2_ping` comparison probes intact.
  3. **`flush_dns_on_start` UI toggle** → omitted on Android because `netd` isolates a fresh empty DNS cache `netId` per `VpnService.establish()` and client in-memory `dns_cache` clears automatically on connect/reconnect.
  4. **Standalone CLI, public `/tmp` control socket, 750ms `mtime` file polling, `tls.mode: files` external paths, 32-bit ABIs, and QR/URL subscription import** → trimmed in favor of sandboxed `tls.mode: inline` `.dodo.yaml` import (system file association, Share sheet, SAF picker, clipboard/text paste).
- **Added in Android V1:** Per-App VPN (`addDisallowedApplication` / `addAllowedApplication`), Quick Settings `TileService`, system Always-on VPN handling, and an APK-bundled default `GeoLite2-Country.mmdb` with manual `.mmdb` update support.

## Consequences

- Zero wire-protocol or `dodo-server` changes; desktop `dodo-ui`, `dodo-client`, `dodo-helper`, and `dodo-dns-stub` remain backwards-compatible with zero regression.
- Android automatic datapath capacity caps its physical RAM sizing input (default `1 GiB` envelope ceiling, manual overrides respected) and raises `RLIMIT_NOFILE` soft limit at startup so background services stay within mobile OS memory budgets.
- Inside HarmonyOS 7.0+ DroiTong, VPN capture applies to apps running inside the DroiTong Android container; native HarmonyOS system-wide capture remains a future native `VpnExtensionAbility` shell reusing `crates/dodo-mobile`.
