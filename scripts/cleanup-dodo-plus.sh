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

# Check both the executable and its control argument. A stale pidfile may
# point to a different instance of the very same binary.
matches_instance() {
  local pid=$1 name=$2 sock=$3 flag=--control-sock exe args
  [[ "$name" != dodo-helper ]] || flag=--sock
  exe=$(ps -p "$pid" -o comm= 2>/dev/null) || return 1
  [[ "${exe##*/}" == "$name" ]] || return 1
  args=$(ps -ww -p "$pid" -o args= 2>/dev/null) || return 1
  case " $args " in
    *" $flag $sock "*|*" $flag=$sock "*) return 0 ;;
    *" $flag "*|*" $flag="*) return 1 ;;
    *) [[ "$sock" == "/tmp/dodo-plus-${name#dodo-}.sock" ]] ;;
  esac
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
  if ! matches_instance "$pid" "$expected_proc" "$sock"; then
    return 0
  fi
  if [[ "$expected_proc" == dodo-helper && -S "$sock" ]]; then
    # Release netcfg before sending the termination signal.
    python3 - "$sock" <<'PYTHON' 2>/dev/null || true
import socket, sys
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(1)
    client.connect(sys.argv[1])
    client.sendall(b'{"op":"reset_netcfg"}\n')
    client.recv(4096)
PYTHON
  fi
  matches_instance "$pid" "$expected_proc" "$sock" || return 0
  log "SIGTERM pid=$pid (sock=$sock)"
  if [[ "$need_sudo" -eq 1 ]]; then
    run_sudo kill -TERM "$pid"
  else
    kill -TERM "$pid" 2>/dev/null || true
  fi
  sleep "$GRACE_SEC"
  if ps -p "$pid" >/dev/null 2>&1; then
    matches_instance "$pid" "$expected_proc" "$sock" || return 0
    log "SIGKILL pid=$pid"
    if [[ "$need_sudo" -eq 1 ]]; then
      run_sudo kill -KILL "$pid"
    else
      kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
}

remove_stale_artifacts() {
  python3 - "$1" <<'PYTHON'
import fcntl, os, socket, stat, sys

sock = sys.argv[1]
pidfile, lockfile = sock + ".pid", sock + ".lock"

def identity(path):
    try:
        st = os.lstat(path)
        return st.st_dev, st.st_ino
    except FileNotFoundError:
        return None

def skip(reason):
    print(f"==> cleanup: skip {sock} ({reason})")
    sys.exit(1)

try:
    paths = (sock, pidfile, lockfile)
    before = {path: identity(path) for path in paths}
    if before[pidfile]:
        if not stat.S_ISREG(os.lstat(pidfile).st_mode):
            skip("unexpected pidfile type")
        with os.fdopen(os.open(pidfile, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
            pid = f.read(64).strip()
        if pid.isdecimal() and 0 < int(pid) <= 2**31 - 1:
            try:
                os.kill(int(pid), 0)
            except ProcessLookupError:
                pass
            else:
                skip(f"live pid={pid}")
    if before[lockfile]:
        # Serialize against a concurrent dodo startup until all unlinks finish.
        fd = os.open(lockfile, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if before[sock] and stat.S_ISSOCK(os.lstat(sock).st_mode):
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(0.5)
            try:
                probe.connect(sock)
            except (ConnectionRefusedError, FileNotFoundError):
                pass
            else:
                skip("listener active")
    if any(identity(path) != before[path] for path in paths):
        skip("artifacts changed during cleanup")
    for path in paths:
        if before[path] and identity(path) == before[path]:
            os.unlink(path)
except (OSError, ValueError) as error:
    skip(str(error))
PYTHON
}

# Include orphan sidecars even when the socket pathname has already disappeared.
preserved_live=0
cleanup_scope() {
  local pattern=$1 need_sudo=$2 path sock pid
  local IFS=''
  local seen=()
  for path in $pattern $pattern.lock $pattern.pid; do
    sock=${path%.lock}
    sock=${sock%.pid}
    [[ -e "$path" || -L "$path" ]] || continue
    local duplicate=0 previous
    for previous in "${seen[@]:-}"; do
      [[ "$previous" != "$sock" ]] || duplicate=1
    done
    [[ $duplicate == 0 ]] || continue
    seen+=("$sock")
    kill_by_pidfile "$sock" "$need_sudo"
    if ! remove_stale_artifacts "$sock"; then
      preserved_live=1
    fi
  done
}

cleanup_scope "$HELPER_SOCK_GLOB" 1
cleanup_scope "$CLIENT_SOCK_GLOB" 0

# Fallback argv patterns — cargo debug paths only (never bare "dodo" / dodo.app)
if [[ $preserved_live == 0 && -z "${DODO_CLIENT_SOCK:-}" && -z "${DODO_HELPER_SOCK:-}" ]]; then
  log "pkill fallback (path-scoped)"
  pkill -f '/dodo-plus/.*/dodo-client' 2>/dev/null || true
  pkill -f '/dodo-plus/.*/dodo-helper' 2>/dev/null || true
  # Only escalate via sudo when a root-owned helper is actually running.
  if pgrep -u 0 -f '/dodo-plus/.*/dodo-helper' >/dev/null 2>&1; then
    run_sudo pkill -f '/dodo-plus/.*/dodo-helper'
  fi
fi

log "done"
