#!/usr/bin/env bash
# Assert connect/disconnect cycles do not inflate utun count (pump FD reclaim).
# Requires: macOS + sudo (or LaunchDaemon helper) + local QUIC server.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: macOS-only" >&2
  exit 1
fi

CONTROL_SOCK="/tmp/dodo-plus-client-utun-reclaim.sock"
HELPER_SOCK="${DODO_HELPER_SOCK:-/var/run/dodo-plus/helper.sock}"
QUIC_ADDR="127.0.0.1:4440"
CLIENT_LOG="/tmp/dodo-client-utun-reclaim.log"
SERVER_PID=""
CLIENT_PID=""
OWN_SERVER=0
OWN_HELPER=0
HELPER_PID=""

count_utun() { ifconfig -l | tr ' ' '\n' | grep -c '^utun' || true; }

cleanup() {
  set +e
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY' 2>/dev/null || true
import os, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect(os.environ["CONTROL_SOCK"])
    s.sendall(b'{"op":"disconnect"}\n')
    s.recv(65536)
except Exception:
    pass
finally:
    s.close()
PY
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  if [[ "${OWN_HELPER}" -eq 1 ]] && [[ -n "${HELPER_PID}" ]]; then
    sudo kill "${HELPER_PID}" 2>/dev/null || true
  fi
  if [[ "${OWN_SERVER}" -eq 1 ]] && [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -f "${CONTROL_SOCK}"
}
trap cleanup EXIT

cargo build -q -p dodo-server -p dodo-client -p dodo-helper

if [[ ! -S "${HELPER_SOCK}" ]]; then
  HELPER_SOCK="/tmp/dodo-plus-helper-utun-reclaim.sock"
  sudo rm -f "${HELPER_SOCK}"
  sudo ./target/debug/dodo-helper --sock "${HELPER_SOCK}" --replace \
    >/tmp/dodo-helper-utun-reclaim.log 2>&1 &
  HELPER_PID=$!
  OWN_HELPER=1
  for _ in $(seq 1 50); do
    [[ -S "${HELPER_SOCK}" ]] && break
    sleep 0.1
  done
fi

ping_ok() { ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; }
if ! ping_ok; then
  ./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp \
    >/tmp/dodo-server-utun-reclaim.log 2>&1 &
  SERVER_PID=$!
  OWN_SERVER=1
  for _ in $(seq 1 40); do
    ping_ok && break
    sleep 0.1
  done
fi

rm -f "${CONTROL_SOCK}" "${CLIENT_LOG}"
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  --dns-stub 127.0.0.1:15353 \
  --replace \
  >"${CLIENT_LOG}" 2>&1 &
CLIENT_PID=$!

export CONTROL_SOCK
python3 - <<'PY'
import json, os, re, socket, sys, time, subprocess

CONTROL = os.environ["CONTROL_SOCK"]

def utun_count():
    out = subprocess.check_output(["ifconfig", "-l"], text=True)
    return sum(1 for x in out.split() if x.startswith("utun"))

def request(obj, timeout=25.0):
    deadline = time.time() + 20
    last = None
    while time.time() < deadline:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(CONTROL)
            s.sendall((json.dumps(obj) + "\n").encode())
            buf = b""
            while b"\n" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
            s.close()
            return json.loads(buf.split(b"\n", 1)[0].decode())
        except (FileNotFoundError, ConnectionRefusedError, OSError) as e:
            last = e
            time.sleep(0.1)
    print(f"error: control not ready: {last}", file=sys.stderr)
    sys.exit(1)

before = utun_count()
print(f"utun before={before}")

tuns = []
for i in range(3):
    st = request({"op": "connect"}, timeout=30.0)
    tun = st.get("tun_name") or ""
    if not st.get("connected") or not re.fullmatch(r"utun\d+", tun):
        print(f"error: connect {i}: {st}", file=sys.stderr)
        sys.exit(1)
    tuns.append(tun)
    request({"op": "disconnect"}, timeout=10.0)
    time.sleep(0.3)

after = utun_count()
print(f"utun after={after} tuns={tuns}")
# Allow +0..+1 noise; must not grow by ~3.
if after > before + 1:
    print(f"error: utun inflated by {after - before} (leaked FDs?)", file=sys.stderr)
    sys.exit(1)
print("PASS: utun reclaim ok")
PY
