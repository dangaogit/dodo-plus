#!/usr/bin/env bash
# Install dodo-helper + dodo-dns-stub as system LaunchDaemons (OpenVPN-like: admin once).
# Requires: macOS + sudo. Builds release binaries if needed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HELPER_PLIST_SRC="${ROOT}/deploy/macos/app.dodoplus.helper.plist"
DNS_PLIST_SRC="${ROOT}/deploy/macos/app.dodoplus.dns-stub.plist"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: LaunchDaemon install is macOS-only" >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E "$0" "$@"
fi

# Drop privileges for cargo build (root cargo pollutes target/).
build_as_user() {
  local pkgs=("$@")
  local user="${SUDO_USER:-}"
  local pkg_args=()
  local p
  for p in "${pkgs[@]}"; do
    pkg_args+=(-p "${p}")
  done
  if [[ -z "${user}" || "${user}" == "root" ]]; then
    (cd "${ROOT}" && cargo build -q --release "${pkg_args[@]}")
    return
  fi
  sudo -u "${user}" -H bash -c "cd $(printf %q "${ROOT}") && cargo build -q --release $(printf '%q ' "${pkg_args[@]}")"
}

# shellcheck source=lib/git-version.sh
source "${ROOT}/scripts/lib/git-version.sh"
dodo_load_git_version

HELPER_SRC="${DODO_HELPER_BIN:-}"
DNS_SRC="${DODO_DNS_STUB_BIN:-}"
NEED_BUILD=()
if [[ -z "${HELPER_SRC}" || ! -x "${HELPER_SRC}" ]]; then
  NEED_BUILD+=(dodo-helper)
fi
if [[ -z "${DNS_SRC}" || ! -x "${DNS_SRC}" ]]; then
  NEED_BUILD+=(dodo-dns-stub)
fi
if [[ "${#NEED_BUILD[@]}" -gt 0 ]]; then
  echo "==> cargo build --release ${NEED_BUILD[*]}"
  build_as_user "${NEED_BUILD[@]}"
fi
HELPER_SRC="${HELPER_SRC:-${ROOT}/target/release/dodo-helper}"
DNS_SRC="${DNS_SRC:-${ROOT}/target/release/dodo-dns-stub}"
if [[ ! -x "${HELPER_SRC}" ]]; then
  echo "error: helper binary not found: ${HELPER_SRC}" >&2
  exit 1
fi
if [[ ! -x "${DNS_SRC}" ]]; then
  echo "error: dns-stub binary not found: ${DNS_SRC}" >&2
  exit 1
fi

/bin/bash "${ROOT}/deploy/macos/install-daemons.sh" \
  "${HELPER_SRC}" "${DNS_SRC}" "${HELPER_PLIST_SRC}" "${DNS_PLIST_SRC}" \
  "${DODO_VERSION}" "${DODO_GIT_SHA}" "${DODO_GIT_DIRTY}"
