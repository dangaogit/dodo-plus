#!/usr/bin/env bash
# Path-scoped residual cleanup for dodo-plus only (not legacy dodo / OpenVPN).
#
# Safety:
#   - Never bare `pkill dodo`
#   - Never match `/Applications/dodo.app` or OpenVPN Connect
#   - Only dodo-plus socks (/tmp/dodo-plus-*.sock) and cargo path argv patterns
set -euo pipefail

CLIENT_SOCK_GLOB="${DODO_CLIENT_SOCK:-/tmp/dodo-plus-client*.sock}"
HELPER_SOCK_GLOB="${DODO_HELPER_SOCK:-/tmp/dodo-plus-helper*.sock}"
# Fractional sleep is portable on macOS/BSD; avoid bc.
GRACE_SEC="${DODO_CLEANUP_GRACE_SEC:-0.5}"

log() { echo "==> cleanup: $*"; }

run_sudo() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@" 2>/dev/null || true
  elif sudo -n "$@" 2>/dev/null; then
    return 0
  elif [[ -t 0 ]]; then
    sudo "$@" 2>/dev/null || true
  fi
}

kill_by_pidfile() {
  local sock=$1
  local need_sudo=${2:-0}
  local pf="${sock}.pid"
  [[ ! -L "$pf" && -f "$pf" ]] || return 0
  local pid
  pid=$(tr -d '[:space:]' <"$pf" || true)
  [[ "$pid" =~ ^[0-9]+$ ]] && [[ "$pid" -gt 1 ]] || return 0
  local expected_proc="dodo-client"
  if [[ "$need_sudo" -eq 1 ]]; then
    expected_proc="dodo-helper"
    local owner_uid
    if [[ "$(uname -s)" == "Darwin" ]]; then
      owner_uid=$(stat -f %u "$pf" 2>/dev/null || echo "")
    else
      owner_uid=$(stat -c %u "$pf" 2>/dev/null || echo "")
    fi
    if [[ "$owner_uid" != "0" ]]; then
      if [[ "$owner_uid" == "$(id -u)" ]]; then
        # User-owned mock helper (--mock-tun); never escalate with sudo.
        need_sudo=0
      else
        return 0
      fi
    fi
  fi
  local proc_args
  proc_args=$(ps -p "$pid" -o args= 2>/dev/null || true)
  if [[ -z "$proc_args" ]]; then
    rm -f "$pf" "${sock}.lock" "$sock" 2>/dev/null || true
    return 0
  fi
  if [[ "$proc_args" != *"$expected_proc"* ]]; then
    log "skip pid=$pid (unexpected process for $pf)"
    return 0
  fi
  log "SIGTERM pid=$pid (sock=$sock)"
  if [[ "$need_sudo" -eq 1 ]]; then
    run_sudo kill -TERM "$pid"
  else
    kill -TERM "$pid" 2>/dev/null || true
  fi
  sleep "$GRACE_SEC"
  if ps -p "$pid" >/dev/null 2>&1; then
    proc_args=$(ps -p "$pid" -o args= 2>/dev/null || true)
    [[ "$proc_args" == *"$expected_proc"* ]] || return 0
    log "SIGKILL pid=$pid"
    if [[ "$need_sudo" -eq 1 ]]; then
      run_sudo kill -KILL "$pid"
    else
      kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
}

# Best-effort: ask live helper to reset netcfg before kill.
reset_helper_if_alive() {
  local sock=$1
  [[ -S "$sock" ]] || return 0
  python3 - "$sock" <<'PY' 2>/dev/null || true
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(1)
try:
    s.connect(sys.argv[1])
    s.sendall(b'{"op":"reset_netcfg"}\n')
    s.recv(4096)
except Exception:
    pass
finally:
    s.close()
PY
}

log "reset + stop helpers"
for sock in $HELPER_SOCK_GLOB; do
  [[ -e "$sock" || -e "${sock}.pid" ]] || continue
  reset_helper_if_alive "$sock"
  kill_by_pidfile "$sock" 1
done

log "stop clients"
for sock in $CLIENT_SOCK_GLOB; do
  [[ -e "$sock" || -e "${sock}.pid" ]] || continue
  # graceful disconnect if control sock up
  if [[ -S "$sock" ]]; then
    python3 - "$sock" <<'PY' 2>/dev/null || true
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(1)
try:
    s.connect(sys.argv[1])
    s.sendall(b'{"op":"disconnect"}\n')
    s.recv(4096)
    s.sendall(b'{"op":"shutdown"}\n')
    s.recv(4096)
except Exception:
    pass
finally:
    s.close()
PY
  fi
  kill_by_pidfile "$sock" 0
done

# Fallback argv patterns — cargo debug paths only (never bare "dodo" / dodo.app)
log "pkill fallback (path-scoped)"
pkill -f '/dodo-plus/.*/dodo-client' 2>/dev/null || true
pkill -f '/dodo-plus/.*/dodo-helper' 2>/dev/null || true
# Only escalate via sudo when a root-owned helper is actually running.
if pgrep -u 0 -f '/dodo-plus/.*/dodo-helper' >/dev/null 2>&1; then
  run_sudo pkill -f '/dodo-plus/.*/dodo-helper'
fi

rm -f /tmp/dodo-plus-client*.sock /tmp/dodo-plus-client*.sock.lock /tmp/dodo-plus-client*.sock.pid \
      /tmp/dodo-plus-helper*.sock /tmp/dodo-plus-helper*.sock.lock /tmp/dodo-plus-helper*.sock.pid \
      2>/dev/null || true

log "done"
