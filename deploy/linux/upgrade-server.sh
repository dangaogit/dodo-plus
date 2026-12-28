#!/usr/bin/env bash
# Disconnect-safe atomic upgrade for dodo-server on systemd Linux hosts.
#
# Pre-flights ELF/glibc execution (`--version`) and config + TLS validation
# (`--verify-config --strict-files`) BEFORE touching the live binary. When
# invoked with `--detach`, runs the binary swap, service restart, admin-socket
# health check, and automatic rollback inside an isolated transient systemd unit
# (or `setsid nohup` fallback) so dropping an SSH/VPN session mid-restart never
# aborts the release.
set -euo pipefail

LINUX_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${LINUX_DIR}/../.." && pwd)"
BIN_SRC="${DODO_SERVER_BIN:-}"
PREFIX="${PREFIX:-/usr/local}"
PROFILE="/etc/dodo-plus/server.yaml"
ADMIN_SOCK="/run/dodo-plus/server-admin.sock"
SERVICE="dodo-server"
LOG_FILE="/var/log/dodo-plus/upgrade.log"
MODE="foreground"

usage() {
  cat <<'EOF'
Usage: upgrade-server.sh [OPTIONS]

Options:
  --bin <PATH>         New dodo-server binary (default: auto-detect package bin/ or target/release/)
  --profile <PATH>     Server config YAML to verify before swap (default: /etc/dodo-plus/server.yaml)
  --admin-sock <PATH>  Admin Unix socket for post-restart health check (default: /run/dodo-plus/server-admin.sock)
  --service <NAME>     systemd unit name (default: dodo-server)
  --log <PATH>         Upgrade journal file (default: /var/log/dodo-plus/upgrade.log)
  --detach             Run swap + restart + healthcheck + rollback detached from SSH session
  -h, --help           Show this help
EOF
  exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) BIN_SRC="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --admin-sock) ADMIN_SOCK="$2"; shift 2 ;;
    --service) SERVICE="$2"; shift 2 ;;
    --log) LOG_FILE="$2"; shift 2 ;;
    --detach) MODE="detach"; shift ;;
    --_worker) MODE="worker"; shift ;;
    -h|--help) usage 0 ;;
    *) echo "error: unknown option: $1" >&2; usage 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E "$0" \
    ${BIN_SRC:+--bin "${BIN_SRC}"} \
    --profile "${PROFILE}" \
    --admin-sock "${ADMIN_SOCK}" \
    --service "${SERVICE}" \
    --log "${LOG_FILE}" \
    $([[ "${MODE}" == "detach" ]] && echo --detach || true) \
    $([[ "${MODE}" == "worker" ]] && echo --_worker || true)
fi

if [[ -z "${BIN_SRC}" ]]; then
  if [[ -x "${ROOT}/bin/dodo-server" ]]; then
    BIN_SRC="${ROOT}/bin/dodo-server"
  elif [[ -x "${LINUX_DIR}/../../bin/dodo-server" ]]; then
    BIN_SRC="${LINUX_DIR}/../../bin/dodo-server"
  elif [[ -x "${ROOT}/target/release/dodo-server" ]]; then
    BIN_SRC="${ROOT}/target/release/dodo-server"
  fi
fi

if [[ -z "${BIN_SRC}" || ! -f "${BIN_SRC}" || -L "${BIN_SRC}" || ! -x "${BIN_SRC}" ]]; then
  echo "error: valid executable dodo-server binary not found (BIN_SRC='${BIN_SRC}')" >&2
  exit 1
fi
BIN_SRC="$(cd "$(dirname "${BIN_SRC}")" && pwd)/$(basename "${BIN_SRC}")"
TARGET_BIN="${PREFIX}/bin/dodo-server"

log() {
  local ts
  ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf '[%s] %s\n' "${ts}" "$*" | tee -a "${LOG_FILE}"
}

check_admin_health() {
  local sock="$1"
  [[ -S "${sock}" ]] || return 1
  local reply=""
  if command -v socat >/dev/null 2>&1; then
    reply="$(printf 'health\n' | socat -T 2 - "UNIX-CONNECT:${sock}" 2>/dev/null || true)"
  elif command -v python3 >/dev/null 2>&1; then
    reply="$(python3 - "${sock}" <<'PY' 2>/dev/null || true
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2.0)
s.connect(sys.argv[1])
s.sendall(b"health\n")
print(s.recv(256).decode("utf-8", "replace").strip())
s.close()
PY
)"
  else
    return 0
  fi
  [[ "${reply}" == "ok" ]]
}

install -d -m 0750 -o dodo -g dodo "$(dirname "${LOG_FILE}")" 2>/dev/null \
  || mkdir -p "$(dirname "${LOG_FILE}")"
touch "${LOG_FILE}"
chmod 0640 "${LOG_FILE}" 2>/dev/null || true

# Synchronous pre-flight BEFORE detaching so ABI/config mistakes fail fast
# without touching the live binary or restarting the running VPN service.
NEW_VER="$("${BIN_SRC}" --version | tr -d '\r')"
if [[ -z "${NEW_VER}" ]]; then
  echo "error: failed to execute '${BIN_SRC} --version'" >&2
  exit 1
fi
if [[ ! -f "${PROFILE}" ]]; then
  echo "error: server profile not found at ${PROFILE}" >&2
  exit 1
fi
"${BIN_SRC}" --verify-config "${PROFILE}" --strict-files >/dev/null

OLD_VER="none"
if [[ -x "${TARGET_BIN}" ]]; then
  OLD_VER="$("${TARGET_BIN}" --version 2>/dev/null | tr -d '\r' || echo "unknown")"
fi

SYSCTL_SRC="${LINUX_DIR}/99-dodo-plus.conf"
if [[ "${MODE}" == "worker" ]]; then
  SYSCTL_SRC="$0.conf"
elif [[ ! -f "${SYSCTL_SRC}" ]]; then
  SYSCTL_SRC="${ROOT}/99-dodo-plus.conf"
fi

if [[ "${MODE}" == "detach" ]]; then
  UNIT_NAME="dodo-server-upgrade-$(date -u '+%Y%m%d%H%M%S')-$$"
  # Copy staged binary into /usr/local/bin/.dodo-server.pending.<unit> before
  # detaching so caller cleanup of /tmp or home dirs cannot race the worker.
  PENDING_BIN="${PREFIX}/bin/.dodo-server.pending.${UNIT_NAME}"
  install -m 0755 -o root -g root "${BIN_SRC}" "${PENDING_BIN}"
  SCRIPT_COPY="${PREFIX}/bin/.dodo-server-upgrade.${UNIT_NAME}.sh"
  install -m 0700 -o root -g root "$0" "${SCRIPT_COPY}"

  if [[ -f "${SYSCTL_SRC}" ]]; then
    install -m 0644 -o root -g root "${SYSCTL_SRC}" "${SCRIPT_COPY}.conf"
  fi
  log "PREFLIGHT_OK mode=detach unit=${UNIT_NAME} old='${OLD_VER}' new='${NEW_VER}'"
  if command -v systemd-run >/dev/null 2>&1; then
    systemd-run \
      --no-block \
      --unit="${UNIT_NAME}" \
      --collect \
      --quiet \
      /bin/bash -c "sleep 0.5; \"${SCRIPT_COPY}\" --_worker --bin \"${PENDING_BIN}\" --profile \"${PROFILE}\" --admin-sock \"${ADMIN_SOCK}\" --service \"${SERVICE}\" --log \"${LOG_FILE}\"; rc=\$?; rm -f \"${PENDING_BIN}\" \"${SCRIPT_COPY}\" \"${SCRIPT_COPY}.conf\"; exit \$rc"
    echo "ok: launched detached systemd unit ${UNIT_NAME} (log: ${LOG_FILE})"
  else
    setsid nohup /bin/bash -c "sleep 0.5; \"${SCRIPT_COPY}\" --_worker --bin \"${PENDING_BIN}\" --profile \"${PROFILE}\" --admin-sock \"${ADMIN_SOCK}\" --service \"${SERVICE}\" --log \"${LOG_FILE}\"; rc=\$?; rm -f \"${PENDING_BIN}\" \"${SCRIPT_COPY}\" \"${SCRIPT_COPY}.conf\"; exit \$rc" \
      </dev/null >>"${LOG_FILE}" 2>&1 &
    echo "ok: launched detached background worker pid=$! (log: ${LOG_FILE})"
  fi
  exit 0
fi

# Worker / foreground execution: atomic swap -> restart -> healthcheck -> auto-rollback.
if [[ -f "${SYSCTL_SRC}" && -d /etc/sysctl.d ]]; then
  install -m 0644 "${SYSCTL_SRC}" /etc/sysctl.d/99-dodo-plus.conf
  sysctl -p /etc/sysctl.d/99-dodo-plus.conf >/dev/null || log "WARN some network settings were not applied"
fi

STAMP="$(date -u '+%Y%m%d-%H%M%S')"
BACKUP_BIN=""
if [[ -f "${TARGET_BIN}" ]]; then
  BACKUP_BIN="${TARGET_BIN}.bak-${STAMP}"
  cp -pf "${TARGET_BIN}" "${BACKUP_BIN}"
fi

STAGE_BIN="${TARGET_BIN}.stage.$$"
install -m 0755 -o root -g root "${BIN_SRC}" "${STAGE_BIN}"
sync "${STAGE_BIN}" 2>/dev/null || sync
mv -f "${STAGE_BIN}" "${TARGET_BIN}"

log "SWAPPED target=${TARGET_BIN} backup='${BACKUP_BIN:-none}' new='${NEW_VER}'"

rollback() {
  local reason="$1"
  log "UPGRADE_FAILED reason='${reason}' initiating rollback"
  if [[ -n "${BACKUP_BIN}" && -f "${BACKUP_BIN}" ]]; then
    local rb_stage="${TARGET_BIN}.rollback.$$"
    install -m 0755 -o root -g root "${BACKUP_BIN}" "${rb_stage}"
    mv -f "${rb_stage}" "${TARGET_BIN}"
    systemctl restart "${SERVICE}" || true
    log "ROLLED_BACK restored='${BACKUP_BIN}' active='$(systemctl is-active "${SERVICE}" || true)'"
  fi
  exit 1
}

if ! systemctl restart "${SERVICE}"; then
  rollback "systemctl restart ${SERVICE} returned non-zero"
fi

HEALTH_OK=0
for _ in $(seq 1 30); do
  if systemctl is-active --quiet "${SERVICE}" && check_admin_health "${ADMIN_SOCK}"; then
    HEALTH_OK=1
    break
  fi
  sleep 0.5
done

if [[ "${HEALTH_OK}" -ne 1 ]]; then
  rollback "post-restart health check timed out (service=$(systemctl is-active "${SERVICE}" || true), sock=${ADMIN_SOCK})"
fi

LIVE_VER="$("${TARGET_BIN}" --version | tr -d '\r')"
MAIN_PID="$(systemctl show -p MainPID --value "${SERVICE}" 2>/dev/null || echo unknown)"
log "UPGRADE_OK pid=${MAIN_PID} old='${OLD_VER}' live='${LIVE_VER}' backup='${BACKUP_BIN:-none}'"
