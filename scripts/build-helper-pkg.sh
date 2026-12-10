#!/usr/bin/env bash
# Build a component .pkg that installs LaunchDaemon helper + dns-stub (unsigned).
# For distribution, sign/notarize the product (see docs/signing.md / #13).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: pkg build is macOS-only" >&2
  exit 1
fi

# shellcheck source=lib/git-version.sh
source "${ROOT}/scripts/lib/git-version.sh"
dodo_load_git_version
VERSION="${DODO_PKG_VERSION:-${DODO_VERSION}}"
OUT_DIR="${ROOT}/target/pkg"
STAGE="${OUT_DIR}/stage"
IDENTIFIER="app.dodoplus.helper"
PKG="${OUT_DIR}/dodo-plus-helper-${VERSION}.pkg"

echo "==> cargo build --release -p dodo-helper -p dodo-dns-stub"
cargo build -q --release -p dodo-helper -p dodo-dns-stub

rm -rf "${STAGE}"
mkdir -p \
  "${STAGE}/Library/PrivilegedHelperTools" \
  "${STAGE}/Library/LaunchDaemons" \
  "${STAGE}/var/run/dodo-plus"

install -m 0755 "${ROOT}/target/release/dodo-helper" \
  "${STAGE}/Library/PrivilegedHelperTools/app.dodoplus.helper"
install -m 0755 "${ROOT}/target/release/dodo-dns-stub" \
  "${STAGE}/Library/PrivilegedHelperTools/app.dodoplus.dns-stub"
install -m 0644 "${ROOT}/deploy/macos/app.dodoplus.helper.plist" \
  "${STAGE}/Library/LaunchDaemons/app.dodoplus.helper.plist"
install -m 0644 "${ROOT}/deploy/macos/app.dodoplus.dns-stub.plist" \
  "${STAGE}/Library/LaunchDaemons/app.dodoplus.dns-stub.plist"
{
  echo "version=${VERSION}"
  echo "git_sha=${DODO_GIT_SHA}"
  echo "git_dirty=${DODO_GIT_DIRTY}"
  echo "sha256=$(shasum -a 256 "${STAGE}/Library/PrivilegedHelperTools/app.dodoplus.helper" | awk '{print $1}')"
} >"${STAGE}/Library/PrivilegedHelperTools/app.dodoplus.helper.version"
{
  echo "version=${VERSION}"
  echo "git_sha=${DODO_GIT_SHA}"
  echo "git_dirty=${DODO_GIT_DIRTY}"
  echo "sha256=$(shasum -a 256 "${STAGE}/Library/PrivilegedHelperTools/app.dodoplus.dns-stub" | awk '{print $1}')"
} >"${STAGE}/Library/PrivilegedHelperTools/app.dodoplus.dns-stub.version"

# postinstall: bootstrap launchd for helper + dns-stub
SCRIPTS="${OUT_DIR}/scripts"
rm -rf "${SCRIPTS}"
mkdir -p "${SCRIPTS}"
# Installer.app passes pkg-specific arguments to postinstall.
install -m 0644 "${ROOT}/deploy/macos/install-daemons.sh" "${SCRIPTS}/install-daemons.sh"
cat >"${SCRIPTS}/postinstall" <<'EOS'
#!/bin/bash
exec /bin/bash "$(dirname "$0")/install-daemons.sh"
EOS
chmod 0755 "${SCRIPTS}/postinstall"

echo "==> pkgbuild → ${PKG}"
mkdir -p "${OUT_DIR}"
pkgbuild \
  --root "${STAGE}" \
  --scripts "${SCRIPTS}" \
  --identifier "${IDENTIFIER}" \
  --version "${VERSION}" \
  --install-location / \
  "${PKG}"

echo "ok: ${PKG}"
echo "    install: sudo installer -pkg ${PKG} -target /"
echo "    note: unsigned — Gatekeeper may block until #13 signing/notarization"
