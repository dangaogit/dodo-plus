# macOS LaunchDaemon helper + DNS stub (OpenVPN-like)

Install `dodo-helper` and `dodo-dns-stub` once as system LaunchDaemons. After that, Connect no longer needs a per-session admin prompt: the App discovers `/var/run/dodo-plus/helper.sock` and reuses `127.0.0.1:53`, and leaves both daemons running on quit.

## User path (preferred)

```bash
./scripts/package-macos-dmg.sh          # Apple Silicon (arm64) Release App + Helpers + DMG
# open target/dmg/DodoPlus-macos.dmg → drag to Applications → Connect once (admin)
# 钉钉/浏览器下载若提示「已损坏」：xattr -cr /Applications/DodoPlus.app
```

On **first Connect**, the App installs both LaunchDaemons from `Contents/Helpers/` (one admin password). Later Connect / Quit do not prompt.

Dev shortcut (Debug App with embedded bins):

```bash
./scripts/rebuild-macos-app.sh --embed-helpers --open
```

## Paths

| Item | Path |
|------|------|
| Helper label | `app.dodoplus.helper` |
| Helper binary | `/Library/PrivilegedHelperTools/app.dodoplus.helper` |
| Helper version stamp | `/Library/PrivilegedHelperTools/app.dodoplus.helper.version` |
| Helper plist | `/Library/LaunchDaemons/app.dodoplus.helper.plist` |
| Helper sock | `/var/run/dodo-plus/helper.sock` (`0660`, re-owned to console user) |
| Helper log | `/var/log/dodo-plus-helper.log` |
| DNS stub label | `app.dodoplus.dns-stub` |
| DNS stub binary | `/Library/PrivilegedHelperTools/app.dodoplus.dns-stub` |
| DNS stub version stamp | `/Library/PrivilegedHelperTools/app.dodoplus.dns-stub.version` |
| DNS stub plist | `/Library/LaunchDaemons/app.dodoplus.dns-stub.plist` |
| DNS stub listen | `127.0.0.1:53` |
| DNS stub control sock | `/tmp/dodo-plus-client.sock` (App default) |
| DNS stub log | `/var/log/dodo-plus-dns-stub.log` |
| App bundle helpers | `DodoPlus.app/Contents/Helpers/{dodo-helper,dodo-dns-stub,dodo-client}` |
| App bundle version stamp | `DodoPlus.app/Contents/Resources/helpers.bundle.version` |
| App bundle plists | `DodoPlus.app/Contents/Resources/LaunchDaemons/*.plist` |

Templates:

- [`deploy/macos/app.dodoplus.helper.plist`](../deploy/macos/app.dodoplus.helper.plist)
- [`deploy/macos/app.dodoplus.dns-stub.plist`](../deploy/macos/app.dodoplus.dns-stub.plist)

## Dev / CI only (manual install)

```bash
./scripts/install-helper-launchdaemon.sh    # sudo; builds release bins; safe to re-run
./scripts/uninstall-helper-launchdaemon.sh
./scripts/verify-launchdaemon.sh            # install + connect + assert daemons survive client exit
./scripts/verify-launchdaemon.sh --uninstall
```

Prefer the DMG / App auto-install path for humans. Manual scripts remain for headless CI and lab machines without a GUI Connect.

## Why DNS stub is a LaunchDaemon

Product VPN hijacks system DNS to `127.0.0.1`, so the stub must bind privileged port `53`. Without a daemon, the App spawned it via `sudo` / `osascript` on every Connect and killed it on quit — that was the repeated admin password prompt. Helper already owned `networksetup` DNS hijack; the missing piece was owning the `:53` listener.

## Component .pkg (optional)

```bash
./scripts/build-helper-pkg.sh
# → target/pkg/dodo-plus-helper-<git-short-hash>.pkg
sudo installer -pkg target/pkg/dodo-plus-helper-*.pkg -target /
```

Version stamps (`helpers.bundle.version`, `app.dodoplus.helper.version`) use `version=<12-char-sha>[-dirty]`, plus `git_sha` / `git_dirty` / `sha256`.

Unsigned by default — see [`docs/signing.md`](signing.md) before wide distribution. The DMG App path does not require this pkg.

## App discovery order

**Helper**

1. `DODO_HELPER_SOCK` (if set and connectable)
2. LaunchDaemon sock `/var/run/dodo-plus/helper.sock`
3. Ephemeral `/tmp/dodo-plus-helper.sock`
4. Else spawn mock (`DODO_MOCK_TUN=1`) or ad-hoc sudo / osascript helper

**DNS stub**

1. `DODO_EXTERNAL_DNS_STUB=1` → App does nothing
2. If listen is `:53` and LaunchDaemon plist is installed → reuse (wait until answering); **never** prompt
3. Else ad-hoc spawn (mock `:15353` without privilege, or sudo/osascript for `:53`)

**Auto-install** (`dodo-ui` supervisor in `crates/dodo-ui/src/daemon.rs`, first Connect):

1. Skip if `DODO_MOCK_TUN=1` or `DODO_SKIP_PRIVILEGED_INSTALL=1`
2. If App has `Contents/Helpers` + plists and system daemons missing/outdated → one admin install
3. Then reuse LaunchDaemon paths above

When using LaunchDaemon helper / dns-stub, App quit **does not** kill them.

## Sock ownership / multi-user

LaunchDaemon runs as root without `SUDO_UID`. Helper re-owns the sock to:

1. `--reown-uid` / `--reown-gid` if passed
2. else `SUDO_UID` / `SUDO_GID`
3. else owner of `/dev/console` (GUI login user)

Plist defaults `--sock-mode 660` so the console user's group can also connect after fast-user-switch **if** they share that gid. For stricter single-user, set `--sock-mode 600`.

## Relation to ADR 0001

This is step 1 of the macOS distribution ladder (LaunchDaemon first; Network Extension later). See [`docs/adr/0001-privilege-split.md`](adr/0001-privilege-split.md).
