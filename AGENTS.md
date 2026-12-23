# AGENTS.md — Dodo Plus Agent Routing & Invariants

## Design specification routing (Desktop vs Mobile App)

 Desktop and Mobile clients intentionally use **two distinct UI specifications**. Load only the document matching the target surface:

- **Mobile App UI (`android/`, future `ios/` or native mobile shells)** → read [`DESIGN_APP.md`](DESIGN_APP.md). Benchmarked against **OpenVPN Connect (Android / iOS)** and backed by Stitch project `projects/13699528872484726557` (`assets/9ce5e46ef61d4d38b0c796cfec3897ae`): single-column multi-profile toggle cards, inline expandable telemetry, `.dodo.yaml` file/share/paste import, bottom sheets, and 4-tab bottom navigation (`连接` / `分流` / `诊断` / `设置`).
- **Desktop UI (`crates/dodo-ui/`, `.oxi` views, `theme.toml`)** → read [`DESIGN.md`](DESIGN.md). Native `oxiview` **Linear Precision** desktop workstation (`1120×720`, left sidebar, virtual tables, two-pane settings).

## Architecture & domain pointers

- **Domain terms & ubiquitous language** (`Capture`, `Delivery`, `Holding`, `TransportMode`, `Fake-IP`) → read [`CONTEXT.md`](CONTEXT.md).
- **ADR index & crate boundaries** → read [`docs/decisions.md`](docs/decisions.md).
- **Android 16+ (API 36), HarmonyOS 7.0+ (DroiTong / 卓易通), `crates/dodo-mobile` UniFFI, `RawL3`, `SocketProtector`, and in-TUN virtual DNS** → read [`docs/android-client.md`](docs/android-client.md) and [`docs/adr/0010-android-client-architecture.md`](docs/adr/0010-android-client-architecture.md).
- **Windows 10 (21H2+) / Windows 11 desktop client, `DodoPlusService` (`--service` / `--console`), Named Pipe IPC, WHQL Wintun `RawL3`, `IP_UNICAST_IF` `SocketProtector`, in-TUN `VirtualDns`, and dynamic WFP anti-SMHNR / Kill-Switch** → read [`docs/windows-client.md`](docs/windows-client.md) and [`docs/adr/0011-windows-client-architecture.md`](docs/adr/0011-windows-client-architecture.md).
- **macOS LaunchDaemon & privileged helper IPC** → read [`docs/macos-launchdaemon.md`](docs/macos-launchdaemon.md) and [`docs/helper-protocol.md`](docs/helper-protocol.md).
- **Black-box connection diagnostics & secret redaction** → read [`docs/client-diagnostics.md`](docs/client-diagnostics.md) (`dodo_bridge::diagnostics_bundle` is the shared source of truth across desktop and mobile).

## Core engineering invariants

- **Shared rules & redaction**: Keep UI-agnostic rule conversion (`dodo_bridge::rules`) and diagnostic report redaction (`dodo_bridge::diagnostics_bundle`) in `crates/dodo-bridge` so desktop `dodo-ui` and mobile `dodo-mobile` stay identical.
- **Android / DroiTong hard requirements**: `minSdk = 36`, `targetSdk = 36`, 64-bit ABIs only (`arm64-v8a`, `x86_64`), 16 KB ELF segment alignment (`-Wl,-z,max-page-size=16384`), pure AOSP dependencies (zero Google Play Services), software-compatible Android Keystore fallback, and `plan_android_routes` protection ensuring the TUN `/30` virtual DNS IP and Fake-IP `198.18.0.0/15` stay captured inside TUN.
- **Windows hard requirements**: 64-bit targets only (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`), unmodified Microsoft WHQL-signed `wintun.dll` loaded via signature-verified absolute path, Win32 IP Helper API instead of shelling out to `netsh.exe`/`route.exe`, big-endian `ifindex.to_be()` for IPv4 `IP_UNICAST_IF` via `SocketProtector`, dynamic WFP (`FWPM_SESSION_FLAG_DYNAMIC`) blocking physical `:53`/`:853` SMHNR leaks without ever whitelisting `svchost.exe`, TUN `/30` + Fake-IP `198.18.0.0/15` route-exclusion protection, and user-scoped Windows Credential Manager isolated from `%ProgramData%\DodoPlus\`.
- **Server & desktop build isolation**: Default workspace builds (`cargo check --workspace`, `cargo test --workspace`, `cargo build --release -p dodo-server`) must succeed on hosts without Android SDK/NDK installed.

## Verification gates

- **Rust workspace & desktop headless UI**:
  ```bash
  cargo check --workspace --tests
  cargo test --workspace
  cargo run -p dodo-ui -- --headless
  ```
- **Mobile UniFFI bindings & Android NDK 16 KB build**:
  ```bash
  ./scripts/build-android.sh --bindings-only
  ./scripts/build-android.sh --release --verify-align
  ```
