# Helper protocol v0 (+ P6 DNS/routes)

JSON contract between **dodo-client** (userspace) and **dodo-helper** (privileged netcfg + TUN). Separate from the client control socket.

**Split plane (ADR 0003):** helper installs **Capture** (utun + split-default + DNS hijack). Per-A `ensure_host_route` pave is compat (`DODO_DNS_PAVE`), not the product classifier. See [`userspace-delivery.md`](userspace-delivery.md).

**Protocol version:** `helper: 0` (wire schema; not the product build)  
**Product version:** git short hash on `hello_ok.version` / `hello_ok.git_sha` (binaries: `--version`)  
**Rust types:** `crates/dodo-bridge` (`helper` module)  
**ADR:** [`docs/adr/0001-privilege-split.md`](adr/0001-privilege-split.md)

## Transport

| Item | Value |
|------|-------|
| Socket | Unix stream; App/CLI default `/tmp/dodo-plus-helper.sock`; LaunchDaemon `/var/run/dodo-plus/helper.sock` |
| Mode | `0600`; root helper re-owns to `--reown-uid`/`gid`, else `SUDO_UID`/`GID`, else macOS `/dev/console` owner |
| Framing | One JSON line request → one JSON line response |

On success of `create_tun`, **immediately after** the JSON response line, the helper sends one message with `SCM_RIGHTS` (1-byte payload + one fd).

## Privilege modes

| Mode | CLI | TUN / netcfg |
|------|-----|----------------|
| Mock | `dodo-helper --mock-tun` | `mock0`; DNS/routes **recorded only** |
| Real (ad-hoc) | `sudo` / App `osascript` | real utun; sock usually under `/tmp` |
| Real (LaunchDaemon) | App first Connect auto-install / `./scripts/install-helper-launchdaemon.sh` (dev) | real utun; sock `/var/run/dodo-plus/helper.sock`; survives App quit |

When launched as root **without** `sudo` (LaunchDaemon or App `osascript`), sock reown uses `--reown-uid`/`--reown-gid` or the console user. Plain `sudo …` still uses `SUDO_UID`/`SUDO_GID`.

## Auth (peercred + caps)

| Knob | Effect |
|------|--------|
| `DODO_HELPER_ALLOW_UIDS=501,502` | Accept only listed peer UIDs (`getpeereid` / `SO_PEERCRED`). Empty/unset = open. |
| `DODO_HELPER_CAPS=create_tun,ping,…` | Subset of ops granted; missing cap → `{op:error,code:cap_denied}`. Empty/unset = all `helper_caps()`. |

`hello_ok.caps` lists the **granted** set. Per-op hard-check runs on every request (hello itself needs no cap).

```bash
./scripts/verify-helper-auth.sh
```

## Ops (client → helper)

| op | Fields | Purpose |
|----|--------|---------|
| `hello` | `helper:0` | Protocol version / caps |
| `ping` | — | Liveness |
| `create_tun` / `destroy_tun` | — | TUN + SCM_RIGHTS |
| `hijack_dns` | `ifaces[]`, `servers[]` (default `127.0.0.1`) | Point DNS at local stub |
| `restore_dns` | `restore{iface→servers[]}` | Empty list → `Empty` |
| `ensure_host_route` | `dest`, optional `gateway` / `iface` | Pave host route |
| `ensure_global_routes` | `tun`, `server`, `gateway`, optional `direct_cidrs[]`, `tunnel_cidrs[]` | Capture + booked DIRECT bypass / TUNNEL exceptions |
| `clear_global_routes` | optional `server` | Drop `/1`, ifscope, booked `bypass:` / `tun-cidr:`, optional server host |
| `remove_host_route` | `dest` | Tear down a booked host / keyed route |
| `get_netcfg` | — | Snapshot `{mock,dns,routes}` |
| `reset_netcfg` | — | Restore all recorded DNS + delete all recorded routes (`reset_all`) |

`hello_ok.caps` includes the above netcfg ops. `hello_ok` also carries optional `version` (12-char git SHA, `-dirty` if the tree was dirty) and `git_sha` (full). Older helpers omit both.

## Lifecycle / cleanup

| Event | Helper | Client |
|-------|--------|--------|
| `disconnect` | `restore_dns{}` + remove routes + `destroy_tun` bookkeeping | drop TUN fd (utun gone); pump JoinHandle abort+await |
| SIGTERM | `reset_all` + unlink sock/lock/pid | same as disconnect then exit |
| `create_tun` while dirty netcfg | auto `reset_all` first | — |
| New op `reset_netcfg` | `reset_all` | used by cleanup script |

**utun reclaim:** the TUN pump must not use nested `tokio::spawn` for up/down — aborting the outer task used to detach children stuck on `utun` read and leak interfaces across reconnect (`scripts/verify-utun-reclaim.sh`).

## Client lifecycle

| Flag / env | Effect |
|------------|--------|
| (default, mode ≠ off, TUN pump on) | Capture: split-default `0/1`+`128/1` + server exclude |
| `--apply-netcfg` or `DODO_APPLY_NETCFG=1` | also hijack DNS (+ server host route if not already) |
| `--no-tun-pump` | keep tunnel stream for `debug_*`; **no** Capture (reader-less utun must not steal default) |
| `DODO_DNS_PAVE=1` | compat: per-A `ensure_host_route` |
| `DODO_CAPTURE_GLOBAL_ONLY=1` | rollback: Capture only in `global` |

App mock path passes `--apply-netcfg` (bookkeeping only with `--mock-tun`).

## App path (macOS shell)

| Env / install | Behavior |
|---------------|----------|
| LaunchDaemon installed | Reuse `/var/run/dodo-plus/helper.sock`; **no** admin prompt; App quit leaves helper up |
| *(default, no daemon)* | Real `dodo-helper` (sudo/`osascript`), **TUN pump ON**, **no** DNS/route hijack |
| `DODO_MOCK_TUN=1` | `--mock-tun` helper + `--apply-netcfg` (stub Netcfg UI) |
| `DODO_APPLY_NETCFG=1` | Also pass `--apply-netcfg` on real path (short DNS/route window) |
| `DODO_HELPER_SOCK=…` | Force helper sock path (discovery override) |

Verify:

```bash
./scripts/verify-app-real-path.sh        # sudo; utun + pump; no DNS hijack (Capture routes still apply)
./scripts/package-macos-dmg.sh           # user path: DMG → Connect auto-installs
./scripts/install-helper-launchdaemon.sh # once (dev/CI without GUI)
./scripts/verify-launchdaemon.sh         # daemon survives client exit
```

Docs: [`docs/macos-launchdaemon.md`](macos-launchdaemon.md).

## Verify (earlier)

```bash
./scripts/verify-p6-mock.sh          # mock netcfg, no sudo
./scripts/verify-p7-utun-cli.sh      # real utun, no DNS/route, --no-tun-pump
./scripts/verify-p8-netcfg-real.sh   # real DNS+route, needs sudo; restores on EXIT
```
