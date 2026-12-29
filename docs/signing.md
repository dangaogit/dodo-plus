# macOS signing & notarization

Unsigned LaunchDaemon / .pkg installs work for lab machines with SIP-aware admin installs. Distribution to other Macs needs **Developer ID** signing + notarization.

## Prerequisites

| Item | Env / note |
|------|------------|
| Developer ID Application | `DODO_SIGN_IDENTITY` e.g. `Developer ID Application: Example (TEAMID)` |
| Developer ID Installer | `DODO_INSTALLER_IDENTITY` e.g. `Developer ID Installer: Example (TEAMID)` |
| Notary credentials | `DODO_NOTARY_PROFILE` keychain profile from `xcrun notarytool store-credentials` |
| Team ID | `DODO_TEAM_ID` |

## Sign helper binary

```bash
export DODO_SIGN_IDENTITY="Developer ID Application: …"
./scripts/sign-helper.sh
# signs target/release/dodo-helper and / optional PrivilegedHelperTools copy
```

## Sign & notarize component pkg

```bash
./scripts/build-helper-pkg.sh
export DODO_INSTALLER_IDENTITY="Developer ID Installer: …"
export DODO_NOTARY_PROFILE=dodo-notary
./scripts/sign-and-notarize-pkg.sh target/pkg/dodo-plus-helper-0.1.0.pkg
```

## App + DMG (preferred distribution)

Both packaging commands build only the Apple Silicon target (`aarch64-apple-darwin`). The script checks that the app, client, helper and DNS stub each contain only `arm64` before creating the DMG.

```bash
export DODO_SIGN_IDENTITY="Developer ID Application: …"
export DODO_NOTARY_PROFILE=dodo-notary
./scripts/package-macos-dmg.sh --sign
# → target/dmg/DodoPlus-macos.dmg (App embeds Helpers; first Connect installs LaunchDaemons)
```

For local testing, build an ad-hoc signed app in an unsigned DMG.

```bash
./scripts/package-macos-dmg.sh
```

## Gatekeeper 「已损坏」after DingTalk / browser download

Modern macOS reports **“DodoPlus 已损坏，无法打开”** for a quarantined app that is ad-hoc signed or whose seal is invalid. Downloads via browsers, DingTalk or AirDrop can set `com.apple.quarantine`.

After dragging to `/Applications`:

```bash
xattr -cr /Applications/DodoPlus.app
open /Applications/DodoPlus.app
```

The unsigned DMG also contains `打开说明.txt` and `如果提示已损坏请双击.command`.

`embed-app-helpers.sh` writes `helpers.bundle.version` **before** signing the app bundle (no `--deep`). Signing after adding the stamp used to invalidate the seal; Gatekeeper then always showed 「已损坏」on first launch from a download.

Wide distribution still needs Developer ID + notarization (`--sign`). Without it, every quarantined copy needs the `xattr` step.

Or sign an existing App:

```bash
./scripts/sign-and-notarize-app.sh path/to/DodoPlus.app
```

## PrivilegedHelperTools

The LaunchDaemon binary under `/Library/PrivilegedHelperTools/` must be signed with the **same team** as the App if you later migrate to SMJobBless. For current LaunchDaemon-only path, Developer ID Application on the helper + notarized pkg is sufficient.

## Verify

```bash
./scripts/verify-signing.sh   # dry checks + codesign -dv when identity set
```

Without Apple credentials, verify runs structural checks only (`DODO_SKIP_NOTARY=1` default).
