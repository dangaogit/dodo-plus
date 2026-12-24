# ADR 0011: Windows client architecture, privilege service, and WFP/Wintun datapath

**Status:** Accepted

**Date:** 2026-12-23  
**Design specification:** [`docs/windows-client.md`](../windows-client.md)

## Context

Dodo Plus ships a native macOS desktop client (`dodo-ui` + `dodo-client` + root `dodo-helper` and `:53` `dodo-dns-stub` LaunchDaemons, ADR 0001) and an Android 16+ / HarmonyOS DroiTong mobile client (`crates/dodo-mobile` UniFFI + `VpnService`, ADR 0010). We now expand desktop support to **Windows 10 (21H2+) and Windows 11 (`x86_64` and `aarch64`)** while preserving 100% of `dodo-client`'s dual-transport (HTTP/3 QUIC + pooled HTTP/2 TLS-TCP), userspace split delivery (ADR 0003 / ADR 0009), bounded capacity negotiation (ADR 0004), `Holding` kill-switch (ADR 0007), outbound-aware DNS, and redacted black-box diagnostics.

Unlike macOS:
1. Windows **Wintun** (`wintun.dll`) exposes a shared-memory packet ring (`WINTUN_SESSION_HANDLE` + Win32 auto-reset read event) rather than a passable file descriptor; opening an adapter and ring session requires administrator / `LocalSystem` privileges in the packet-reading process itself, making macOS's `dodo-helper` `SCM_RIGHTS` fd handoff model inapplicable without introducing redundant cross-process packet copies.
2. Windows 10/11 enables **Smart Multi-Homed Name Resolution (SMHNR)** by default, dispatching concurrent DNS queries through `svchost.exe (Dnscache)` across all active adapters, while `127.0.0.1:53` frequently collides with Hyper-V ICS, WSL2, and Docker Desktop.
3. Desktop UI follows [`DESIGN.md`](../../DESIGN.md) (`crates/dodo-ui` `.oxi` Linear Precision views), using the native Win32/D3D12 backend in `oxiview 0.0.1-alpha.5` with automatic WARP/CPU fallback.

## Decision

### 1. Dual-mode two-process topology (`P4`) and Named Pipe control IPC (`I1`)

- **Production service topology:** Unprivileged `dodo-plus.exe` (`crates/dodo-ui`) runs in the interactive user session (zero daily UAC prompts, preserving normal Explorer drag-and-drop under Windows UIPI) and communicates with `dodo-client.exe --service` running as a `LocalSystem` Windows Service (`DodoPlusService`), which owns the Wintun ring session, routes, and WFP filters directly in-process with zero cross-process packet copies.
- **Desktop lifecycle.** Closing the window hides it in the system tray. The UI keeps running and a second launch restores the existing window. UI activation is independent of the service mutex and tunnel lifetime.
- **Standalone / dev console mode:** The same `dodo-client.exe` binary also supports `--console` (elevated standalone execution) so local development, CI, and portable debugging share the exact same control protocol without requiring service registration.
- **Named Pipe IPC (`\\.\pipe\dodo-plus-client`):** Replaces Unix `/tmp/dodo-plus-client.sock` on Windows using `tokio::net::windows::named_pipe` with `FILE_FLAG_FIRST_PIPE_INSTANCE`, a strict SDDL/DACL (`SYSTEM`, `Administrators`, and `Authenticated Interactive Users` only), and `GetNamedPipeClientProcessId` peer auditing. The upper `dodo_bridge::control` JSON-line schema remains 100% unchanged.
- **Session 0 storage & user-scoped credentials:** Machine state (`rules.yaml`, `prefs.json`, active non-secret profile metadata, `GeoLite2-Country.mmdb`) lives under `%ProgramData%\DodoPlus\` with restrictive NTFS ACLs. User credentials (`username` / `password`) live in the interactive user's **Windows Credential Manager** (user-scoped DPAPI) managed by `dodo-ui` and are delivered in-memory via `SetCredentials` over the Named Pipe.

### 2. Official WHQL Wintun (`T1`), IP Helper routes (`R1`), and `IP_UNICAST_IF` `SocketProtector` (`E1`)

- **Wintun L3 ring (`T1`):** Uses WireGuard's unaltered Microsoft WHQL-signed `wintun.dll` (0.14+). A dedicated high-priority OS reader thread drains up to 64 raw L3 IP packets per wakeup (`TunBatch` + `TunFraming::RawL3`) into `tun_pump` without per-packet syscalls when the ring is non-empty.
- **Win32 IP Helper capture routes (`R1`):** Configures the Wintun `/30` unicast address (`CreateUnicastIpAddressEntry`, avoiding physical subnet collisions and never excluding the TUN `/30` or Fake-IP `198.18.0.0/15`), `0.0.0.0/1` + `128.0.0.0/1` low-metric capture routes (`CreateIpForwardEntry2`, `MIB_IPPROTO_NETMGMT`), VPN server `/32` exclude, and booked `DIRECT` `ip-cidr` kernel bypass routes—never shelling out to localized `netsh.exe` or `route.exe`.
- **Outbound loop prevention (`E1`):** Generalizes `dodo_core::SocketProtector` across Unix `RawFd` and Windows `RawSocket`. On Windows, `WindowsSocketProtector` tracks the best non-Wintun physical `InterfaceIndex` via `GetBestRoute2` + `NotifyIpInterfaceChange` and applies `setsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, &ifindex.to_be())` (network byte order) plus physical source IPv4 binding to every outside QUIC, pooled H2, `TcpRelay` DIRECT, `DirectUdp`, direct DNS, and diagnostic probe socket. Physical interface handovers trigger an immediate 0ms `Holding` reconnect.

### 3. In-TUN `VirtualDns` + dynamic WFP anti-SMHNR & `Holding` kill-switch (`D1` + Checklist 6)

- **In-TUN `VirtualDns` (`D1`):** Sets the Wintun adapter DNS server to the virtual peer IP (default `10.8.0.1`) and reuses `dodo-client::virtual_dns` inside `tun_pump` (answering `:53` UDP/TCP and sending immediate TCP RST on `:853`), eliminating any `:53` host listener (`dodo-dns-stub` is not deployed on Windows) and avoiding WSL2 / Hyper-V ICS port conflicts.
- **Dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`):** A single dynamic WFP engine handle enforces:
  1. **SMHNR DNS leak prevention:** Permits outbound UDP/TCP `53` and `853` from `dodo-client.exe` itself (`FWPM_CONDITION_ALE_APP_ID`) and DNS traffic addressed to the Wintun interface LUID, while blocking all other outbound `:53` / `:853` traffic on physical adapters (critically **never** whitelisting `svchost.exe`, forcing `Dnscache` queries exclusively into Wintun).
  2. **`Holding` kill-switch & IPv6 leak block:** Blocks non-loopback global IPv6 egress (paired with Wintun `::/1` + `8000::/1` blackhole routes and `VirtualDns` `AAAA`/`HTTPS` `NODATA`) and retains capture + leak protection across reconnects while permitting DHCP (`67/68`), ARP/NDP, and loopback. If `dodo-client.exe` crashes or is killed, the Windows kernel tears down the dynamic WFP session immediately with zero persistent network lockout.

### 4. Windows diagnostics, single-instance self-healing, and packaging

- **Single-instance & crash recovery (ADR 0002):** Combines `Global\DodoPlusServiceLock` Named Mutex, `FILE_FLAG_FIRST_PIPE_INSTANCE`, dynamic WFP auto-teardown, and startup cleanup of stale Wintun adapters and `MIB_IPPROTO_NETMGMT` routes.
- **Driverless black-box diagnostics:** Replaces Unix `tcpdump` / `IP_RECVERR` and shell commands with Winsock `SIO_UDP_CONNRESET` / `WSAEMSGSIZE` observation, IP Helper interface/MTU/metric snapshots, `IcmpSendEcho2Ex`, and WinINET (`HKCU\...\Internet Settings\ProxyEnable`) system proxy conflict detection—without bundling Npcap.
- **Installer and signing.** Windows packaging uses upstream `oxiview`'s official native Rust installer stack (`oxiview-bundler`, `oxiview-installer-core`, and `oxiview-windows-installer` `0.0.1-alpha.5`) inside an isolated Windows-only workspace (`deploy/windows/installer/` + `deploy/windows/oxiview.toml`) so macOS, Linux, and Android builds remain completely unaffected. `DodoPlus-x86_64-Setup.exe` uses a CPU-only `oxiview` setup UI (excluding `wgpu`), Ed25519 manifest signing (`scope = "machine"` under `%ProgramFiles%\Oxiview Apps\app.dodoplus.client\stable\`), immutable version slots with rollback support, and receipt-verified `DodoPlusService` + tray lifecycle hooks in `dodo-setup` and `dodo-maintenance` (`Launcher.exe` / `Maintenance.exe`). Both `x86_64` and `aarch64` stage `dodo-plus.exe`, `dodo-client.exe`, and `wintun.dll` by default (`-SkipUi` for service-only staging). Optional Authenticode signing covers only first-party executables and the assembled `Setup.exe`, preserving the original WHQL signature on `wintun.dll`.
- **Brand icons.** macOS, Windows and Android share the dog and plus mark from `logo.png`. All Windows executables (`dodo-plus.exe`, `dodo-client.exe`, `dodo-setup.exe`, and `Launcher.exe` / `Maintenance.exe`) embed `deploy/windows/AppIcon.ico`. Android uses a monochrome variant for notifications and Quick Settings.

## Consequences

- Zero wire-protocol or `dodo-server` changes; macOS (`dodo-ui`, `dodo-client`, `dodo-helper`, `dodo-dns-stub`) and Android (`dodo-mobile`) remain backwards-compatible with zero regression.
- macOS and Windows share the same `.oxi` views. Windows CI checks the GUI subsystem and embedded icon resources for both architectures and runs `dodo-plus.exe --headless` on x86_64.
