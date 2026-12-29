#!/usr/bin/env bash
# Build a Release DMG for Apple Silicon (arm64 app and helpers).
#
# Usage:
#   ./scripts/package-macos-dmg.sh
#   ./scripts/package-macos-dmg.sh --sign   # needs DODO_SIGN_IDENTITY + DODO_NOTARY_PROFILE
#
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DO_SIGN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --sign) DO_SIGN=1 ;;
    -h|--help)
      sed -n '2,6p' "$0"
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: DMG packaging is macOS-only" >&2
  exit 1
fi

APP_NAME="DodoPlus"
OUT_DIR="${ROOT}/target/dmg"
STAGE="${OUT_DIR}/dmg-stage"
DMG_PATH="${OUT_DIR}/DodoPlus-macos.dmg"
DMG_SIGNED_PATH="${OUT_DIR}/DodoPlus-macos-signed.dmg"
APP_SRC="${OUT_DIR}/${APP_NAME}.app"

# Pin the target even when the packaging shell runs under Rosetta.
TARGET="aarch64-apple-darwin"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"
BIN_DIR="${TARGET_DIR}/${TARGET}/release"
echo "==> [1/4] build Apple Silicon binaries (${TARGET})"
if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -Fxq "${TARGET}"; then
  rustup target add "${TARGET}"
fi
cargo build --locked --release --target "${TARGET}" --target-dir "${TARGET_DIR}" \
  -p dodo-ui -p dodo-client -p dodo-helper -p dodo-dns-stub

echo "==> [2/4] assemble DodoPlus.app"
rm -rf "${APP_SRC}"
mkdir -p "${APP_SRC}/Contents/MacOS" "${APP_SRC}/Contents/Resources"
cp "${BIN_DIR}/dodo-plus" "${APP_SRC}/Contents/MacOS/DodoPlus"
chmod 0755 "${APP_SRC}/Contents/MacOS/DodoPlus"
if [[ ! -f "${ROOT}/deploy/macos/AppIcon.icns" && -f "${ROOT}/logo.png" ]]; then
  echo "==> generate deploy/macos/AppIcon.icns"
  bash "${ROOT}/scripts/generate-brand-assets.sh"
fi
if [[ -f "${ROOT}/deploy/macos/AppIcon.icns" ]]; then
  cp "${ROOT}/deploy/macos/AppIcon.icns" "${APP_SRC}/Contents/Resources/AppIcon.icns"
fi
cat >"${APP_SRC}/Contents/Info.plist" <<'PLIST'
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

echo "==> [3/4] embed helpers and verify arm64 bundle"
"${ROOT}/scripts/embed-app-helpers.sh" "${APP_SRC}" release "${BIN_DIR}"
for bin in "${APP_SRC}/Contents/MacOS/DodoPlus" "${APP_SRC}/Contents/Helpers/"{dodo-helper,dodo-dns-stub,dodo-client}; do
  archs="$(lipo -archs "${bin}")"
  if [[ "${archs}" != arm64 ]]; then
    echo "error: expected arm64 only in ${bin}, found ${archs}" >&2
    exit 1
  fi
done
codesign --verify --deep --strict "${APP_SRC}"

if [[ "${DO_SIGN}" -eq 1 ]]; then
  echo "==> codesign + notarize App"
  "${ROOT}/scripts/sign-and-notarize-app.sh" "${APP_SRC}"
fi

echo "==> [4/4] create DMG"
rm -rf "${STAGE}" "${DMG_PATH}" "${DMG_SIGNED_PATH}"
mkdir -p "${STAGE}" "${OUT_DIR}"
cp -R "${APP_SRC}" "${STAGE}/"
ln -s /Applications "${STAGE}/Applications"
if [[ "${DO_SIGN}" -ne 1 ]]; then
  install -m 0755 "${ROOT}/deploy/macos/fix-gatekeeper.command" \
    "${STAGE}/如果提示已损坏请双击.command"
  install -m 0644 "${ROOT}/deploy/macos/OPEN-IF-DAMAGED.txt" \
    "${STAGE}/打开说明.txt"
fi

hdiutil create \
  -volname "Dodo Plus" \
  -srcfolder "${STAGE}" \
  -ov \
  -format UDZO \
  "${DMG_PATH}"

if [[ "${DO_SIGN}" -eq 1 ]]; then
  IDENTITY="${DODO_SIGN_IDENTITY:-}"
  PROFILE="${DODO_NOTARY_PROFILE:-}"
  if [[ -z "${IDENTITY}" || -z "${PROFILE}" ]]; then
    echo "error: --sign requires DODO_SIGN_IDENTITY and DODO_NOTARY_PROFILE" >&2
    exit 1
  fi
  echo "==> codesign + notarize DMG"
  codesign --force --sign "${IDENTITY}" --timestamp "${DMG_PATH}"
  xcrun notarytool submit "${DMG_PATH}" --keychain-profile "${PROFILE}" --wait
  xcrun stapler staple "${DMG_PATH}"
  cp "${DMG_PATH}" "${DMG_SIGNED_PATH}"
  echo "ok: signed DMG → ${DMG_SIGNED_PATH}"
else
  echo "ok: unsigned DMG → ${DMG_PATH}"
fi

echo ""
echo "App: ${APP_SRC}"
echo "DMG: ${DMG_PATH}"
