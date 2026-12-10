#!/usr/bin/env bash
# Regenerate macOS AppIcon.icns from repo-root logo.png for the native oxiview app bundle.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${ROOT}/logo.png"
OUT_ICNS="${ROOT}/deploy/macos/AppIcon.icns"

if [[ ! -f "${SRC}" ]]; then
  echo "error: missing ${SRC}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/dodo-icon-XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT
ICONSET="${TMP_DIR}/AppIcon.iconset"
mkdir -p "${ICONSET}"

for spec in \
  "16:icon_16x16.png" \
  "32:icon_16x16@2x.png" \
  "32:icon_32x32.png" \
  "64:icon_32x32@2x.png" \
  "128:icon_128x128.png" \
  "256:icon_128x128@2x.png" \
  "256:icon_256x256.png" \
  "512:icon_256x256@2x.png" \
  "512:icon_512x512.png" \
  "1024:icon_512x512@2x.png"; do
  size="${spec%%:*}"
  file="${spec##*:}"
  sips -z "${size}" "${size}" "${SRC}" --out "${ICONSET}/${file}" >/dev/null
done

iconutil -c icns "${ICONSET}" -o "${OUT_ICNS}"
echo "ok: generated ${OUT_ICNS} from ${SRC}"
