#!/usr/bin/env bash
# Unload and remove dodo-plus LaunchDaemon helper + dns-stub.
set -euo pipefail

HELPER_LABEL="app.dodoplus.helper"
DNS_LABEL="app.dodoplus.dns-stub"
HELPER_BIN="/Library/PrivilegedHelperTools/app.dodoplus.helper"
DNS_BIN="/Library/PrivilegedHelperTools/app.dodoplus.dns-stub"
HELPER_PLIST="/Library/LaunchDaemons/${HELPER_LABEL}.plist"
DNS_PLIST="/Library/LaunchDaemons/${DNS_LABEL}.plist"
SOCK="/var/run/dodo-plus/helper.sock"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: LaunchDaemon uninstall is macOS-only" >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E "$0" "$@"
fi

bootout_label() {
  local label="$1"
  local plist="$2"
  echo "==> bootout ${label}"
  if launchctl print "system/${label}" >/dev/null 2>&1; then
    launchctl bootout "system/${label}" 2>/dev/null || true
  fi
  launchctl unload "${plist}" 2>/dev/null || true
}

bootout_label "${DNS_LABEL}" "${DNS_PLIST}"
bootout_label "${HELPER_LABEL}" "${HELPER_PLIST}"

echo "==> remove plists / binaries / sock"
rm -f "${HELPER_PLIST}" "${DNS_PLIST}"
rm -f "${HELPER_BIN}" "${DNS_BIN}"
rm -f "${HELPER_BIN}.version" "${DNS_BIN}.version"
rm -f "${SOCK}" "${SOCK}.lock" "${SOCK}.pid"
# Leave /var/run/dodo-plus and logs for forensics.

echo "ok: LaunchDaemons ${HELPER_LABEL} + ${DNS_LABEL} removed"
