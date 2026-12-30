# Dodo Plus

**English** | [简体中文](README_ZH.md)

**An end-to-end Rust HTTP/3 (QUIC) and HTTP/2 (TLS-TCP) split-routing VPN platform with a GPU-accelerated native desktop UI powered by [oxiview](https://github.com/oxiview/oxiview) — zero WebView, zero Electron, strict privilege separation.**

> **Current Status (`0.1.0` · Source-Build Only)**: Prebuilt binary installers are not distributed yet; both `dodo-server` and client components are built directly from source on pinned **Rust `1.100.1` stable** (Edition 2024, [`rust-toolchain.toml`](rust-toolchain.toml)). Today the workspace delivers the dual HTTP/3 (QUIC) and pooled HTTP/2 (TLS 1.3 / TCP) data plane, `Capture` + userspace `Delivery` split-routing engine, authenticated dynamic cloud routing rules sync, `Holding` reconnect kill-switch, flight-recorder diagnostics, disconnect-safe Linux `systemd` / Docker server deployment, the ✅ **macOS Connect Client** (`DodoPlus.app` native [`oxiview`](https://github.com/oxiview/oxiview) GPU desktop app with `--headless` CPU verification), and the ✅ **Android Connect Client** (`Android 16+` & `HarmonyOS 7.0+` via DroiTong / 卓易通, 16 KB page-aligned APK). **Windows Connect Client** and **iOS Connect Client** are next on the short-term roadmap.

![Dodo Plus native oxiview Linear Precision UI](docs/assets/ui-showcase.png)

Preview the **Linear Precision** desktop interface built with [`oxiview`](https://github.com/oxiview/oxiview) (interactive native Metal window on macOS, or window-free deterministic CPU rasterization on any host):

```sh
cargo run --release -p dodo-ui
cargo run --release -p dodo-ui -- --headless
```

[Desktop UI Design](DESIGN.md) · [Mobile App UI Design](DESIGN_APP.md) · [Domain Context](CONTEXT.md) · [Decisions & ADRs](docs/decisions.md) · [Server Deployment](docs/deploy-server.md)

## Why Dodo Plus?

- **Dual HTTP-Semantic Transports**: Runs **HTTP/3 over QUIC** (`quinn` + `h3` + protected `h3-datagram`) by default for low-latency multiplexed tunneling, with an explicit **HTTP/2 over TLS 1.3 / TCP** (`tokio-rustls` + pooled `h2`) mode (`1` reserved control/DNS connection + `1`–`64` parallel data connections) for networks that throttle or drop UDP ([transport protocol](docs/transport-protocol.md)).
- **Stable OS Capture, Smart Userspace Delivery**: Installs a minimal, stable set of split-default OS routes (`0.0.0.0/1`, `128.0.0.0/1`, server exclusion, and IPv6 leak-prevention blocks) onto `utun`, then classifies every flow in userspace across `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `GEOIP`, and `TLS ClientHello SNI` into `TUNNEL`, physical-interface-bound `DIRECT`, or `REJECT` — without paving brittle per-domain `/32` kernel routes ([userspace delivery](docs/userspace-delivery.md)).
- **Native GPU Desktop UI Built on `oxiview`**: `crates/dodo-ui` (`dodo-plus`) is written in 100% pure Rust using [`oxiview`](https://github.com/oxiview/oxiview) (crates.io `oxiview` + declarative `.oxi` view modules + compile-time checked `theme.toml`). Every glyph, vector throughput curve, gauge, virtualized table, and modal is self-drawn on the GPU with near-zero idle CPU, bilingual (`中文` / `EN`) switching, Light/Dark themes, and OpenType `tnum` tabular figures ([UI specification](DESIGN.md)).
- **Strict 3-Tier Privilege Separation**: The `dodo-ui` window process and `dodo-client` tunnel daemon run entirely unprivileged. Only the minimal `dodo-helper` and `:53` `dodo-dns-stub` LaunchDaemons run as root — passing the open `utun` file descriptor over `SCM_RIGHTS`, enforcing peer UID credentials, and automatically restoring host DNS and routes if a client crashes ([ADR 0001](docs/adr/0001-privilege-split.md)).
- **Resource-Bounded Admission & Fail-Closed Reconnects**: Client and server negotiate stream, queue, memory, and file-descriptor budgets during `PING`/`PONG` so burst traffic never evicts established flows ([datapath capacity](docs/datapath-capacity.md)), while the `Holding` kill-switch retains `utun` capture and fails DNS closed across transient transport drops ([ADR 0007](docs/adr/0007-kill-switch.md)).

## What Ships Today

### Dual HTTP-Semantic Transports (HTTP/3 QUIC & HTTP/2 TLS-TCP)

- **Client-Terminated TCP & Protected Datagrams**: Userspace `smoltcp`-backed `TcpRelay` terminates tunnel TCP locally and splices byte streams over HTTP `CONNECT` (`/dodo/v1/tcp` on H3), eliminating nested TCP-over-TCP congestion collapse ([ADR 0009](docs/adr/0009-client-terminated-tcp.md)). UDP traffic uses sequence-numbered, fragmenting HTTP/3 Datagrams (with optional loss-triggered 6 ms redundant copies) or pooled HTTP/2 IP Capsules ([ADR 0008](docs/adr/0008-http-semantic-transport.md)).
- **Multi-Connection TCP Pool & Kernel BBR**: When running over `tls_tcp`, a single authenticated session can attach `1`–`64` physical TLS/TCP data channels sharing one admission budget while isolating DNS/control frames on a dedicated channel; Linux servers automatically enable per-socket kernel `bbr` when available ([ADR 0006](docs/adr/0006-tcp-connection-group.md)).
- **TLS Camouflage, Argon2 Auth & Portable Profiles**: Supports private CA or public SAN TLS verification, Argon2id user/password authentication, machine session tokens, pluggable ClientHello ALPN/SNI strategies (`noop`, `sni_hint`, `http_lookalike`, `chrome_quic_v1`), and single-file OpenVPN-style `.dodo.yaml` client profile issuance ([profiles](docs/profiles.md) · [camouflage](docs/camouflage.md)).

### Capture + Userspace Delivery Split Routing

- **Clash-Compatible Rule Engine, Authenticated Cloud Rules Sync & SNI Peek**: Visual rule table and live-compiled YAML editor supporting bidirectional Clash rule syntax, optional MaxMind `GeoLite2-Country.mmdb` lookups, post-auth dynamic **Cloud Rules Sync** (`sync-cloud: true|false`, hot-broadcasting shared server-side `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, and tunnel-safe `IP-CIDR` rules via `--apply-cloud-rules` with `Custom` vs `Cloud` provenance tracking), and bounded `2 KiB / 300 ms` TLS ClientHello SNI inspection on ports `80`/`443` when DNS identity is absent ([userspace delivery](docs/userspace-delivery.md)).
- **Outbound-Aware DNS Stub, Persistent Tunnel DNS & Filtering**: `dodo-dns-stub` (desktop) and in-TUN virtual DNS (mobile) route queries according to domain policy over a persistent multiplexed tunnel DNS stream (preventing domestic/tunnel DNS leaks and avoiding cold-stream setup latency), suppress `AAAA`/`HTTPS`/`SVCB` under IPv4 capture, optionally allocate `198.18.0.0/15` Fake-IP handles, and stream a live 100-entry DNS hit log with `All` / `Tunnel` / `Direct` outbound filters, `Custom` / `Cloud` rule-source badges, and 1-click domain pinning ([DNS stub](docs/dns-stub.md) · [capture routes](docs/global-routes.md)).
- **Flight-Recorder Diagnostics**: Always-on bounded ring buffer and persistent incident windows record QUIC/UDP packet buckets, path probes, route snapshots, and ICMP errors (`IP_RECVERR` on Linux/Android), exporting a secret-redacted diagnostic bundle from desktop or mobile ([client diagnostics](docs/client-diagnostics.md)).

### Native `oxiview` Desktop UI, Android/HarmonyOS Mobile Client & Privilege Split

- **Declarative `.oxi` Desktop Views & Linear Precision Theme**: Built on crates.io [`oxiview`](https://crates.io/crates/oxiview), `oxiview-macros`, and `oxiview-style`. Six precompiled `.oxi` modules (`shell`, `sidebar`, `status_screen`, `rules_screen`, `advanced_screen`, `settings_screen`) pair with `crates/dodo-ui/theme.toml` for compile-time `@role` verification, custom Bezier 30-second DL/UL throughput charts, live datapath pressure gauges, and an interactive `PathTrace` / `Ping` / `DNS` network toolbox ([Desktop UI design](DESIGN.md)).
- **Native Android 16+ & HarmonyOS 7.0+ (DroiTong) Mobile Connect Client**: Built with Kotlin, Jetpack Compose, pure AOSP dependencies (zero Google Play Services), and in-process `crates/dodo-mobile` UniFFI (`arm64-v8a` & `x86_64` with 16 KB ELF/ZIP alignment). Features OpenVPN Connect-style multi-profile cards, `.dodo.yaml` file/share/clipboard import, Android Keystore AES-GCM credential vault (with software fallback for DroiTong), `VpnService` `RawL3` capture + `SocketProtector`, conflict-free `/30` in-TUN virtual DNS, per-app split tunneling, and Quick Settings Tile / Always-on VPN support ([Mobile UI design](DESIGN_APP.md) · [Android architecture](docs/android-client.md)).
- **Zero-Prompt Daily Lifecycle**: On macOS, `DodoPlus.app` supervises its own `dodo-client` child process and installs `app.dodoplus.helper` and `app.dodoplus.dns-stub` once on first Connect; subsequent connects, disconnects, and app restarts require no administrator prompt ([macOS LaunchDaemon](docs/macos-launchdaemon.md) · [helper protocol](docs/helper-protocol.md)).
- **Window-Free Headless Verification**: `dodo-plus --headless` and `dodo-plus --render <DIR>` mount the full reactive UI tree offline on `oxiview`'s `HeadlessPlatform` + `vello_cpu` software rasterizer to verify Dark/Light rendering and export PNG snapshots in CI without a display server.

## Workspace Crates & Binaries

| Crate | Target | Role |
| --- | --- | --- |
| `crates/dodo-core` | Lib + `hash_password` | YAML profiles, Argon2id auth, split-routing `RuleEngine`, TLS/QUIC configs, `smoltcp` `TcpRelay`, EIM/ADF `UdpNat`, IP Capsules, and capacity sizing |
| `crates/dodo-transport` | Lib | Unified HTTP/3 (`quinn` + `h3` + `h3-datagram`) and HTTP/2 (`tokio-rustls` + patched [`vendor/h2`](vendor/h2/DODO-PATCH.md)) transport framing, connection pool, and liveness probes |
| `crates/dodo-bridge` | Lib | JSON-line wire schemas (`ControlRequest`/`ControlResponse`, `HelperRequest`/`HelperResponse`) and single-instance `flock`/pidfile lifecycle locking |
| `crates/dodo-server` | Lib + `dodo-server` | Multi-client QUIC/H3 and TLS-TCP/H2 tunnel server, session registry, admin Unix socket (`health`, `metrics`, `list`, `kick`), and `--issue-client-profile` CLI |
| `crates/dodo-client` | Lib + `dodo-client` | Unprivileged userspace tunnel daemon, `utun` / `RawL3` packet pump, flow classifier, cloud rules subscriber, `Holding` kill-switch, flight recorder, and control server |
| `crates/dodo-mobile` | `cdylib` + `rlib` | UniFFI mobile bridge embedding `dodo-client` + `dodo-dns-stub` in-process for Android (`VpnService`, `SocketProtector`, route planning) and upcoming iOS (`NEPacketTunnelProvider`) |
| `crates/dodo-helper` | Lib + `dodo-helper` | Privileged root helper for macOS `utun` / Linux `/dev/net/tun` creation, `SCM_RIGHTS` FD handoff, split-default routes, and system DNS hijack/restore |
| `crates/dodo-dns-stub` | `dodo-dns-stub` | Local concurrent UDP DNS stub (`:53` LaunchDaemon or `:15353` dev), Fake-IP pool, and policy-aware upstream forwarding |
| `crates/dodo-ui` | Lib + `dodo-plus` | Native desktop UI built with [`oxiview`](https://github.com/oxiview/oxiview) (`.oxi` + Linear Precision `theme.toml`), `dodo-client` supervisor, and `--headless` / `--render` modes |
| `crates/dodo-bench` | `dodo-bench` | Rootless AF-framed Unix socketpair load generator driving up to 1,008 concurrent TCP and 4,096 UDP flows ([benchmark harness](scripts/bench/README.md)) |

## Building & Deploying from Source (Server + Client)

Dodo Plus currently ships **from source only** (no prebuilt binaries or package-manager formulas yet). Follow Steps 1–5 below to build and connect a complete `dodo-server` (Linux) + `DodoPlus.app` / `dodo-client` setup from scratch.

### Step 1: Install Prerequisites & Clone

Install `git`, `openssl`, a C toolchain (`build-essential` on Debian/Ubuntu, `gcc` on AlmaLinux, or `xcode-select --install` on macOS), and [`rustup`](https://rustup.rs/). Entering the repository automatically selects **Rust `1.100.1`** via [`rust-toolchain.toml`](rust-toolchain.toml):

```sh
# Install rustup if you do not have Rust installed yet
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"

# Clone the repository (run on both your server/build host and your client machine)
git clone https://github.com/dangaogit/dodo-plus.git
cd dodo-plus

# Trigger automatic download of the pinned Rust 1.100.1 toolchain and verify
rustc --version
```

### Step 2: Local 60-Second Loopback Smoke Test (Optional, No Root)

Before configuring a remote server, you can verify on a single machine that the server, client, and native `oxiview` UI compile and complete a QUIC handshake on `127.0.0.1:4433` without `sudo`:

```sh
# Terminal 1: start a local dev-TLS QUIC server on 127.0.0.1:4433
cargo run --release -p dodo-server

# Terminal 2: verify QUIC PING/PONG round-trip in an isolated state dir (prints "ok <uuid>")
DODO_STATE_DIR=/tmp/dodo-local-smoke cargo run --release -p dodo-client -- --ping --server 127.0.0.1:4433

# Optional: open the native oxiview desktop window (macOS) or run headless UI check (any OS)
cargo run --release -p dodo-ui
cargo run --release -p dodo-ui -- --headless
```

Stop Terminal 1 with `Ctrl+C` once verified.

### Step 3: Build & Configure `dodo-server` (Linux)

You need a Linux server (Debian 12+ / Ubuntu 22.04+ or AlmaLinux 9 `x86_64`) with a public IPv4 address.

**3a. Build and install `dodo-server`:**

If your Linux server has **2 GiB+ RAM**, clone the repo on the server (Step 1) and compile directly:

```sh
cargo build --release -p dodo-server
sudo ./deploy/linux/install-server.sh
```

*(Beginner tip for 1 GiB RAM VPS instances: compiling Rust directly on a 1 GiB VM can run out of memory. Instead, on your local Mac or Linux PC with Docker installed, run `./scripts/package-linux-amd64.sh` — or `DODO_PACKAGE_DISTRO=debian ./scripts/package-linux-amd64.sh` — upload the generated `dist/dodo-server-linux-x86_64-*.tar.gz` to your server, unpack it, and run `sudo ./install.sh`.)*

`install-server.sh` creates the unprivileged `dodo` system user, `/usr/local/bin/dodo-server`, `/etc/dodo-plus/certs/`, `/etc/dodo-plus/server.yaml`, and [`deploy/linux/dodo-server.service`](deploy/linux/dodo-server.service).

**3b. Generate TLS certificates:**

Clients verify the server certificate against a CA and check that the certificate's **Subject Alternative Name (`SAN`)** matches the `sni` hostname (or IP). Replace `203.0.113.10` below with your server's public IPv4 (and `vpn.example.com` with your domain, or keep `vpn.example.com` as your custom SNI):

```sh
SERVER_IP="203.0.113.10"
SERVER_SNI="vpn.example.com"

sudo openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /etc/dodo-plus/ca.key \
  -out /etc/dodo-plus/certs/ca.crt \
  -days 3650 -subj "/CN=Edge Internal Root CA"

sudo openssl req -newkey rsa:2048 -nodes \
  -keyout /etc/dodo-plus/certs/server.key \
  -out /tmp/dodo-server.csr \
  -subj "/CN=${SERVER_SNI}"

printf "[v3]\nsubjectAltName=DNS:%s,IP:%s\nbasicConstraints=CA:FALSE\n" "${SERVER_SNI}" "${SERVER_IP}" \
  | sudo tee /tmp/dodo-san.cnf >/dev/null

sudo openssl x509 -req -in /tmp/dodo-server.csr \
  -CA /etc/dodo-plus/certs/ca.crt \
  -CAkey /etc/dodo-plus/ca.key -CAcreateserial -CAserial /etc/dodo-plus/ca.srl \
  -out /etc/dodo-plus/certs/server.crt \
  -days 825 -extfile /tmp/dodo-san.cnf -extensions v3

sudo rm -f /tmp/dodo-server.csr /tmp/dodo-san.cnf
sudo chown root:root /etc/dodo-plus/ca.key /etc/dodo-plus/ca.srl
sudo chmod 0600 /etc/dodo-plus/ca.key /etc/dodo-plus/ca.srl
sudo chown root:dodo /etc/dodo-plus/certs /etc/dodo-plus/certs/server.crt /etc/dodo-plus/certs/server.key /etc/dodo-plus/certs/ca.crt
sudo chmod 0750 /etc/dodo-plus/certs
sudo chmod 0640 /etc/dodo-plus/certs/server.crt /etc/dodo-plus/certs/server.key /etc/dodo-plus/certs/ca.crt
```

**3c. Write `/etc/dodo-plus/server.yaml` and open firewall ports:**

Edit `/etc/dodo-plus/server.yaml` (`sudo nano /etc/dodo-plus/server.yaml`, chmod `0640` owned by `root:dodo`; template at [`deploy/linux/server.example.yaml`](deploy/linux/server.example.yaml)):

```yaml
kind: server
listen: "0.0.0.0:443"          # Primary QUIC / HTTP/3 UDP port
tls_tcp:
  listen: "0.0.0.0:8443"       # Optional TLS 1.3 / HTTP/2 TCP port (omit if not needed)
datapath: udp
sni: vpn.example.com           # Must match a DNS entry in your server.crt SAN
tls:
  mode: files
  cert: /etc/dodo-plus/certs/server.crt
  key: /etc/dodo-plus/certs/server.key
  ca: /etc/dodo-plus/certs/ca.crt
auth:
  require_session: true
  users_file: /etc/dodo-plus/users.yaml
# Optional: cloud-shared domain & IP-CIDR routing rules (pulled post-auth; edit on disk and run `sudo dodo-server --profile /etc/dodo-plus/server.yaml --apply-cloud-rules` to validate & live-broadcast)
# cloud_rules_file: /etc/dodo-plus/cloud-rules.yaml
```

Open **`443/udp`** (and **`8443/tcp`** if `tls_tcp` is enabled) in both your cloud provider's security group and host firewall (`ufw` / `firewalld`). Full systemd, Docker Compose, and Linux kernel BBR details are in [`docs/deploy-server.md`](docs/deploy-server.md) and [`docs/production-server.md`](docs/production-server.md).

### Step 4: Create an Account & Issue a Client Profile

Still on the Linux server, run `dodo-server` once to hash a user password (Argon2id) into `/etc/dodo-plus/users.yaml` and emit a self-contained `alice.dodo.yaml` client profile (containing the server endpoint, SNI, TCP fallback endpoint, and inline CA certificate — **without** storing the plaintext password; see [`scripts/issue-client-profile.sh`](scripts/issue-client-profile.sh) and [`docs/prod-tls.md`](docs/prod-tls.md)). A running server reloads `users.yaml`; adding or disabling an account does not restart it.

```sh
# 1. Register user "alice" into users.yaml and generate portable alice.dodo.yaml
#    Replace 203.0.113.10:443 with your server's public IP:port (or domain:port)
sudo DODO_PASSWORD='change-me-strong-password' /usr/local/bin/dodo-server \
  --profile /etc/dodo-plus/server.yaml \
  --add-user \
  --issue-client-profile \
  --remote 203.0.113.10:443 \
  --sni vpn.example.com \
  --username alice \
  -o "$HOME/alice.dodo.yaml"

sudo chown "$(id -u):$(id -g)" "$HOME/alice.dodo.yaml"
chmod 0600 "$HOME/alice.dodo.yaml"

# 2. Dry-run validate the server + client profile pair
sudo /usr/local/bin/dodo-server \
  --verify-config /etc/dodo-plus/server.yaml \
  --verify-client-config "$HOME/alice.dodo.yaml" \
  --strict-files

# 3. Start dodo-server the first time. Later users.yaml edits do not need a restart.
sudo systemctl restart dodo-server
sudo systemctl status dodo-server --no-pager
```

Download `alice.dodo.yaml` to your local computer (for example: `scp user@203.0.113.10:~/alice.dodo.yaml ./`).

### Step 5: Build & Connect the Client (macOS Desktop App or CLI)

**Option A — macOS Native `oxiview` Desktop App (Recommended):**

On your Mac, inside the cloned `dodo-plus` directory, build `DodoPlus.app` from source (compiles `dodo-ui`, `dodo-client`, `dodo-helper`, and `dodo-dns-stub`, embeds the LaunchDaemon helpers into `Contents/Helpers/`, and opens the app — see [`scripts/rebuild-macos-app.sh`](scripts/rebuild-macos-app.sh)):

```sh
# Fast release build into target/release/DodoPlus.app and launch immediately
./scripts/rebuild-macos-app.sh --release --embed-helpers --open

# Package the Apple Silicon (arm64) app and helpers at target/dmg/DodoPlus-macos.dmg
./scripts/package-macos-dmg.sh
```

*(If you copy an unsigned `DodoPlus.app` from another Mac via browser/AirDrop and macOS Gatekeeper reports it as damaged, run `xattr -cr /Applications/DodoPlus.app`; see [`docs/signing.md`](docs/signing.md).)*

Then complete setup inside **Dodo Plus**:

1. Click **Manage** (`管理`) next to **Profiles** (`连接配置`) in the sidebar.
2. Click **Choose .yaml**, select `alice.dodo.yaml`, review the name and click **Add profile** (`新增配置`). You can also paste YAML. The new profile becomes active.
3. Under **Account Login** (`登录账号`), enter `alice` and the password from Step 4, then click **Save Credentials** (`保存凭据`).
4. Go to **Status** (`状态`), select **Rule** (`规则`) or **Global** (`全局`) routing mode in the top bar, and click **Connect** (`连接`).
   - On **first Connect**, macOS asks for your administrator password **once** to install `app.dodoplus.helper` and `app.dodoplus.dns-stub` as system LaunchDaemons. Later connects and restarts do not prompt ([`docs/macos-launchdaemon.md`](docs/macos-launchdaemon.md)).
   - If your local network blocks UDP, open **Settings → Transport & Capacity** (`设置 → 连接传输与容量`), switch from **QUIC** to **TCP (Compatible)** (`TCP（兼容）`), save, and reconnect.

To change profiles, disconnect and select a saved name in the sidebar. Connect when ready. To edit a name or YAML, open **Manage** and click **Update active** (`更新当前`). **Delete active profile** requires confirmation. See [desktop profile storage and migration](docs/desktop-profiles.md) (Chinese).

**Option B — Command-Line Client (`dodo-client` + `dodo-helper` on macOS or Linux):**

```sh
# 1. Build client, helper, and DNS stub binaries from source
cargo build --release -p dodo-client -p dodo-helper -p dodo-dns-stub

# 2. Smoke-test TLS + QUIC connectivity to your remote server (no root / no TUN yet)
./target/release/dodo-client --ping --profile ./alice.dodo.yaml

# 3a. On macOS: install the privileged helper LaunchDaemons once, then start dodo-client
./scripts/install-helper-launchdaemon.sh
DODO_PASSWORD='change-me-strong-password' ./target/release/dodo-client \
  --profile ./alice.dodo.yaml \
  --apply-netcfg

# 3b. In another terminal (or via dodo-ui), trigger tunnel connection over the control socket
printf '{"op":"connect"}\n' | nc -U /tmp/dodo-plus-client.sock
```

To disconnect cleanly from the CLI, send `printf '{"op":"disconnect"}\n' | nc -U /tmp/dodo-plus-client.sock` or press `Ctrl+C`. For Linux `/dev/net/tun`, run `sudo ./target/release/dodo-helper --sock /tmp/dodo-plus-helper.sock` and pass `--helper-sock /tmp/dodo-plus-helper.sock` to `dodo-client`.

### Build the Android APK

On macOS or Linux, install JDK 17, Python 3, CMake and the Android SDK command-line tools. Set `ANDROID_HOME` to the SDK directory. After setup, repeat just the last command. The script uses NDK Clang directly and requires no `cargo-ndk`.

```sh
rustup target add --toolchain 1.100.1 aarch64-linux-android x86_64-linux-android
sdkmanager "platforms;android-36" "build-tools;35.0.0" "ndk;28.2.13676358"
./scripts/build-android.sh --apk --release
```

The script generates Kotlin bindings, checks 16 KB ELF and APK ZIP alignment for both ABIs, verifies the signature and prints the SHA-256 of `dist/dodo-plus-android-release.apk`. Use `--debug` for a debug build. If Gradle produces an unsigned release APK, the script signs it with the local debug key for installation testing only. Configure release signing in Gradle before publishing.

When the GeoIP asset is absent, the script checks `$DODO_GEOIP_DB` then `~/.config/dodo-plus/GeoLite2-Country.mmdb`. Bundle only databases you may redistribute. Add `--require-geoip` to fail if the database is missing.

## Platform Status & Roadmap

### Connect Client Milestones

- [x] ✅ **macOS Connect Client** — Native [`oxiview`](https://github.com/oxiview/oxiview) Metal GPU desktop app (`DodoPlus.app`), privileged LaunchDaemon helper, `:53` DNS stub, and Apple Silicon DMG packaging
- [x] ✅ **Android Connect Client** — Native Android 16+ (API 36) & HarmonyOS 7.0+ (via DroiTong / 卓易通) mobile app (`app.dodoplus`), Jetpack Compose + `dodo-mobile` UniFFI, 16 KB page-aligned APK
- [ ] **Windows Connect Client** — Short-term roadmap: native [`oxiview`](https://github.com/oxiview/oxiview) Win32/D3D12 desktop app + Wintun privileged service helper
- [ ] **iOS Connect Client** — Short-term roadmap: native SwiftUI mobile app following [`DESIGN_APP.md`](DESIGN_APP.md) + Network Extension (`NEPacketTunnelProvider`) + `dodo-mobile` UniFFI

### Full Component Matrix

| Component / Platform | Status | Stack & Coverage |
| --- | --- | --- |
| ✅ **macOS Connect Client** (`aarch64` & `x86_64`) | **Complete** | Native [`oxiview`](https://github.com/oxiview/oxiview) Metal GPU UI (`DodoPlus.app`), `utun` + `SCM_RIGHTS` LaunchDaemon helper, `:53` DNS stub, arm64 DMG & notarization scripts |
| ✅ **Android Connect Client** (`Android 16+` API 36 & `HarmonyOS 7.0+` via DroiTong / 卓易通) | **Complete (Source APK)** | `arm64-v8a` & `x86_64` 16 KB aligned APK, Kotlin + Jetpack Compose + `crates/dodo-mobile` UniFFI. DroiTong capture covers Android apps inside the container. [Mobile design](DESIGN_APP.md) · [Client architecture](docs/android-client.md) |
| **Windows Connect Client** (`x86_64` & `arm64`) | **Planned (Next)** | Pure-domain client/UI compiles portably; native Win32/D3D12 `oxiview` desktop UI + Wintun privileged helper service |
| **iOS Connect Client** (`arm64`) | **Planned (Next)** | Shared [`DESIGN_APP.md`](DESIGN_APP.md) mobile UX + SwiftUI shell + Network Extension (`NEPacketTunnelProvider`) backed by `crates/dodo-mobile` UniFFI |
| **Linux Server** (`x86_64` & `arm64`) | **Production** | AlmaLinux 9 & Debian Bookworm+ `systemd` service, disconnect-safe `upgrade.sh --detach`, Docker Compose, per-socket Linux kernel TCP BBR, live `--apply-cloud-rules`, Unix admin socket & Prometheus metrics |
| **Headless UI Verification** (macOS / Linux / Windows) | **Complete** | `oxiview` `HeadlessPlatform` + `vello_cpu` software rasterizer (`dodo-plus --headless` & `--render`) |
| **Linux Client Daemon** | **CLI / Daemon** | `dodo-client` + `dodo-helper` (`/dev/net/tun` & device-bound `DIRECT` sockets); native Wayland/X11 `oxiview` windowing tracks `oxiview` Linux port |

## Development & Verification

The workspace is pinned to **Rust `1.100.1` stable** (Edition 2024). Run the core test suite, headless `oxiview` UI rasterization gate, and rootless mock-datapath verification scripts from the repository root:

```sh
cargo check --workspace
cargo test --workspace --locked
cargo run -p dodo-ui -- --headless

# Progressive verification suites (P0–P2 & U1–U2 need no root/Docker; P3–P4 use Docker)
./scripts/verify-p0.sh
./scripts/verify-p1.sh
./scripts/verify-p2-mock.sh
./scripts/verify-u1-classify-mock.sh
./scripts/verify-u2-direct-tcp.sh
./scripts/verify-prod-tls.sh
./scripts/verify-p3-docker.sh
./scripts/verify-p4-udp-docker.sh
```

`verify-p0.sh` through `verify-p2-mock.sh` exercise unit tests, rule matching, live control-socket `connect`/`get_state`, `--mock-tun` `SCM_RIGHTS` handoff, and `dodo-ui --headless` rendering without `sudo`. `verify-prod-tls.sh` generates ephemeral local CA/leaf certificates under gitignored `fixtures/tls/` ([`scripts/gen-prod-tls-fixtures.sh`](scripts/gen-prod-tls-fixtures.sh)) and verifies Argon2 authentication and CA rejection. If an interrupted manual privileged test ever leaves an orphan `dodo-client`, `utun`, or dirty DNS setting, run [`./scripts/cleanup-dodo-plus.sh`](scripts/cleanup-dodo-plus.sh) ([ADR 0002](docs/adr/0002-residual-cleanup.md) · [manual acceptance](docs/manual-acceptance.md) · [session auth](docs/session-auth.md) · [one-click VPN](docs/one-click-vpn.md)).

[Domain Context](CONTEXT.md) · [Desktop UI Design](DESIGN.md) · [Mobile App UI Design](DESIGN_APP.md) · [ADR Index](docs/decisions.md) · [Profiles & Auth](docs/profiles.md) · [Transport Protocol](docs/transport-protocol.md)

Dodo Plus is licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE). Copyright © 2026 The dodo-plus Authors.

The [patched h2 crate](vendor/h2/DODO-PATCH.md) retains its [MIT license](vendor/h2/LICENSE). The Gradle Wrapper is licensed under [Apache-2.0](android/gradle/wrapper/LICENSE-APACHE).
