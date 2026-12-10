#!/usr/bin/env bash
# Copy helper/dns-stub/client (+ LaunchDaemon plists) into a DodoPlus.app bundle,
# then (re)sign so the bundle stays codesign-valid.
# Usage: embed-app-helpers.sh /path/to/DodoPlus.app [debug|release] [bin_dir]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="${1:-}"
CFG="${2:-release}"
BIN_DIR="${3:-${ROOT}/target/${CFG}}"

if [[ -z "${APP}" || ! -d "${APP}" ]]; then
  echo "usage: $0 /path/to/DodoPlus.app [debug|release] [bin_dir]" >&2
  exit 2
fi

HELPERS="${APP}/Contents/Helpers"
RESOURCES="${APP}/Contents/Resources"
LD_RES="${RESOURCES}/LaunchDaemons"
STAMP="${RESOURCES}/helpers.bundle.version"

for name in dodo-helper dodo-dns-stub dodo-client; do
  if [[ ! -x "${BIN_DIR}/${name}" ]]; then
    echo "error: missing ${BIN_DIR}/${name} — build cargo first" >&2
    exit 1
  fi
done

mkdir -p "${HELPERS}" "${LD_RES}"
install -m 0755 "${BIN_DIR}/dodo-helper" "${HELPERS}/dodo-helper"
install -m 0755 "${BIN_DIR}/dodo-dns-stub" "${HELPERS}/dodo-dns-stub"
install -m 0755 "${BIN_DIR}/dodo-client" "${HELPERS}/dodo-client"
install -m 0644 "${ROOT}/deploy/macos/app.dodoplus.helper.plist" \
  "${LD_RES}/app.dodoplus.helper.plist"
install -m 0644 "${ROOT}/deploy/macos/app.dodoplus.dns-stub.plist" \
  "${LD_RES}/app.dodoplus.dns-stub.plist"
install -m 0644 "${ROOT}/deploy/macos/install-daemons.sh" "${LD_RES}/install-daemons.sh"
rm -f "${HELPERS}/bundle.version"

# Nested Mach-Os first (codesign changes file hashes). Write the stamp next so
# it is sealed with the bundle. Sign the app only (not a deep re-sign) — a
# deep re-sign used to leave the stamp as an unsigned added file ("已损坏").
IDENTITY="${DODO_SIGN_IDENTITY:--}"
SIGN_OPTS=(--force --options runtime --timestamp=none)
if [[ "${IDENTITY}" != "-" ]]; then
  SIGN_OPTS=(--force --options runtime --timestamp)
fi

echo "==> codesign Helpers (identity=${IDENTITY})"
for bin in dodo-helper dodo-dns-stub dodo-client; do
  codesign "${SIGN_OPTS[@]}" --sign "${IDENTITY}" "${HELPERS}/${bin}"
done

# shellcheck source=lib/git-version.sh
source "${ROOT}/scripts/lib/git-version.sh"
dodo_load_git_version
{
  echo "version=${DODO_VERSION}"
  echo "git_sha=${DODO_GIT_SHA}"
  echo "git_dirty=${DODO_GIT_DIRTY}"
  echo "pkg=0.1.0"
  echo "helper_sha256=$(shasum -a 256 "${HELPERS}/dodo-helper" | awk '{print $1}')"
  echo "dns_stub_sha256=$(shasum -a 256 "${HELPERS}/dodo-dns-stub" | awk '{print $1}')"
  echo "client_sha256=$(shasum -a 256 "${HELPERS}/dodo-client" | awk '{print $1}')"
  echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"${STAMP}"
chmod 0644 "${STAMP}"

if [[ ! -x "${APP}/Contents/MacOS/DodoPlus" ]]; then
  echo "note: no Contents/MacOS/DodoPlus — skip bundle codesign (layout-only)"
  echo "ok: embedded helpers into ${APP}/Contents/Helpers (${CFG})"
  exit 0
fi

echo "==> codesign App bundle"
codesign "${SIGN_OPTS[@]}" --sign "${IDENTITY}" "${APP}"
codesign --verify --deep --strict "${APP}"

echo "ok: embedded helpers into ${APP}/Contents/Helpers (${CFG})"
