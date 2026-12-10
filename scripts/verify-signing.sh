#!/usr/bin/env bash
# #13 signing/notarization wiring checks (no Apple ID required for dry mode).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

test -f docs/signing.md
test -x scripts/sign-helper.sh
test -x scripts/sign-and-notarize-pkg.sh
test -x scripts/sign-and-notarize-app.sh
test -x scripts/build-helper-pkg.sh
test -x scripts/package-macos-dmg.sh
test -x scripts/embed-app-helpers.sh
test -f scripts/lib/macos-universal-bins.sh
test -x deploy/macos/fix-gatekeeper.command
test -f deploy/macos/OPEN-IF-DAMAGED.txt

rg -n 'DODO_SIGN_IDENTITY|notarytool|Developer ID' docs/signing.md scripts/sign-helper.sh >/dev/null
# Stamp must be written before the app bundle is signed (or Gatekeeper says 已损坏).
rg -n 'helpers.bundle.version' scripts/embed-app-helpers.sh >/dev/null
# Signing the bundle with --deep re-signs helpers and historically left the stamp unsigned.
if rg -n 'codesign' scripts/embed-app-helpers.sh | rg -v 'verify' | rg -q -- '--deep'; then
  echo "error: embed-app-helpers.sh must not deep-sign the app bundle" >&2
  exit 1
fi

if [[ -n "${DODO_SIGN_IDENTITY:-}" && -x target/release/dodo-helper ]]; then
  codesign --verify --verbose=2 target/release/dodo-helper 2>/dev/null \
    || echo "note: binary present but not signed yet"
fi

# Regression: embed + stamp must leave a codesign-valid bundle (Intel Gatekeeper).
if [[ "$(uname -s)" == "Darwin" ]] && command -v codesign >/dev/null 2>&1; then
  NEED_BINS=0
  for name in dodo-helper dodo-dns-stub dodo-client; do
    if [[ ! -x "target/release/${name}" ]]; then
      NEED_BINS=1
      break
    fi
  done
  if [[ "${NEED_BINS}" -eq 1 ]]; then
    echo "==> cargo build --release (client/helper/dns-stub) for embed seal check"
    cargo build -q --release -p dodo-client -p dodo-helper -p dodo-dns-stub
  fi
  FAKE_APP="${ROOT}/target/dmg/verify-signing-fake.app"
  rm -rf "${FAKE_APP}"
  mkdir -p "${FAKE_APP}/Contents/MacOS" "${FAKE_APP}/Contents/Resources"
  cat >"${FAKE_APP}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>app.dodoplus.DodoPlus</string>
  <key>CFBundleName</key>
  <string>DodoPlus</string>
  <key>CFBundleExecutable</key>
  <string>DodoPlus</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
</dict>
</plist>
PLIST
  install -m 0755 "${ROOT}/target/release/dodo-client" \
    "${FAKE_APP}/Contents/MacOS/DodoPlus"
  "${ROOT}/scripts/embed-app-helpers.sh" "${FAKE_APP}" release
  codesign --verify --deep --strict "${FAKE_APP}"
  test -f "${FAKE_APP}/Contents/Resources/helpers.bundle.version"
  rm -rf "${FAKE_APP}"
  echo "ok: embed seal (codesign --verify --deep --strict)"
fi

echo "PASS: verify-signing (#13 dry)"
