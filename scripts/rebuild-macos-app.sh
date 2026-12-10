#!/usr/bin/env bash
# Fast local rebuild: pure-Rust oxiview desktop app + client/helper/dns-stub → DodoPlus.app.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

OPEN_APP=0
RELEASE=0
EMBED_HELPERS=0

usage() {
  cat <<'EOF'
Usage: ./scripts/rebuild-macos-app.sh [options]

  Build cargo dodo-ui (dodo-plus) + dodo-client/helper/dns-stub (+ server) → target/<cfg>/DodoPlus.app.
  Does NOT start Docker, kill processes, or install LaunchDaemons.

  --open            Open the App after build
  --release         Build with cargo --release
  --embed-helpers   Copy bins + plists into App Contents/Helpers
  -h, --help        Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --open) OPEN_APP=1 ;;
    --release) RELEASE=1 ;;
    --embed-helpers) EMBED_HELPERS=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

CFG=debug
CARGO_ARGS=(-p dodo-ui -p dodo-client -p dodo-helper -p dodo-dns-stub -p dodo-server)
if [[ "${RELEASE}" -eq 1 ]]; then
  CFG=release
  echo "==> cargo build --release (${CARGO_ARGS[*]})"
  cargo build --release "${CARGO_ARGS[@]}"
else
  echo "==> cargo build (${CARGO_ARGS[*]})"
  cargo build "${CARGO_ARGS[@]}"
fi

APP="${ROOT}/target/${CFG}/DodoPlus.app"
rm -rf "${APP}"
mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Resources"
cp "${ROOT}/target/${CFG}/dodo-plus" "${APP}/Contents/MacOS/DodoPlus"
chmod 0755 "${APP}/Contents/MacOS/DodoPlus"
if [[ ! -f "${ROOT}/deploy/macos/AppIcon.icns" && -f "${ROOT}/logo.png" ]]; then
  bash "${ROOT}/scripts/generate-brand-assets.sh"
fi
if [[ -f "${ROOT}/deploy/macos/AppIcon.icns" ]]; then
  cp "${ROOT}/deploy/macos/AppIcon.icns" "${APP}/Contents/Resources/AppIcon.icns"
fi

cat >"${APP}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>DodoPlus</string>
  <key>CFBundleIdentifier</key><string>app.dodoplus.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Dodo Plus</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

if [[ "${EMBED_HELPERS}" -eq 1 ]]; then
  echo "==> embed helpers (${CFG})"
  chmod +x "${ROOT}/scripts/embed-app-helpers.sh"
  "${ROOT}/scripts/embed-app-helpers.sh" "${APP}" "${CFG}"
else
  codesign --force --options runtime --timestamp=none --sign - "${APP}"
  codesign --verify --deep --strict "${APP}"
fi

echo ""
echo "App:  ${APP}"
echo "Bins: ${ROOT}/target/${CFG}/{dodo-plus,dodo-client,dodo-helper,dodo-dns-stub}"

if [[ "${OPEN_APP}" -eq 1 ]]; then
  echo "==> open App"
  open "${APP}"
fi
