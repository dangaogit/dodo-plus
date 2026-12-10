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

kill_by_pidfile() {
  local sock=$1
  local need_sudo=${2:-0}
  local pf="${sock}.pid"
  [[ -f "$pf" ]] || return 0
  local pid
  pid=$(tr -d '[:space:]' <"$pf" || true)
  [[ -n "${pid}" ]] || return 0
  if ! kill -0 "$pid" 2>/dev/null; then
    rm -f "$pf" "${sock}.lock" "$sock" 2>/dev/null || true
    return 0
  fi
  log "SIGTERM pid=$pid (sock=$sock)"
  if [[ "$need_sudo" -eq 1 ]]; then
    sudo -n kill -TERM "$pid" 2>/dev/null || sudo kill -TERM "$pid" 2>/dev/null || true
  else
    kill -TERM "$pid" 2>/dev/null || true
  fi
  sleep "$GRACE_SEC"
  if kill -0 "$pid" 2>/dev/null; then
    log "SIGKILL pid=$pid"
    if [[ "$need_sudo" -eq 1 ]]; then
      sudo -n kill -KILL "$pid" 2>/dev/null || sudo kill -KILL "$pid" 2>/dev/null || true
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
# root helper needs sudo
sudo -n pkill -f '/dodo-plus/.*/dodo-helper' 2>/dev/null \
  || sudo pkill -f '/dodo-plus/.*/dodo-helper' 2>/dev/null \
  || pkill -f '/dodo-plus/.*/dodo-helper' 2>/dev/null \
  || true

rm -f /tmp/dodo-plus-client*.sock /tmp/dodo-plus-client*.sock.lock /tmp/dodo-plus-client*.sock.pid \
      /tmp/dodo-plus-helper*.sock /tmp/dodo-plus-helper*.sock.lock /tmp/dodo-plus-helper*.sock.pid \
      2>/dev/null || true

log "done"
