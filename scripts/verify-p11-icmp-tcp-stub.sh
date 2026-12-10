#!/usr/bin/env bash
# P11 ICMP + TCP stub: local server userspace ICMP reply + TCP echo; no system routes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-p11-verify.sock"
QUIC_ADDR="127.0.0.1:4435"
TCP_ECHO_PORT=23457
SERVER_PID=""
CLIENT_PID=""
ECHO_PID=""
STATE_DIR="$(mktemp -d)"
export DODO_STATE_DIR="${STATE_DIR}"

cleanup() {
  for pid in "${CLIENT_PID}" "${SERVER_PID}" "${ECHO_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  rm -f "${CONTROL_SOCK}"
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

echo "==> cargo test -p dodo-core -p dodo-bridge -p dodo-server"
cargo test -p dodo-core -p dodo-bridge -p dodo-server

echo "==> build bins"
cargo build -q -p dodo-server -p dodo-client

echo "==> local TCP echo on 127.0.0.1:${TCP_ECHO_PORT}"
python3 - <<PY &
import socket, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", ${TCP_ECHO_PORT}))
srv.listen(8)
def handle(c):
    try:
        while True:
            data = c.recv(65536)
            if not data:
                break
            c.sendall(data)
    finally:
        c.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY
ECHO_PID=$!

rm -f "${CONTROL_SOCK}"
./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp --allow-local-egress \
  >/tmp/dodo-server-p11-verify.log 2>&1 &
SERVER_PID=$!

ready=0
for _ in $(seq 1 40); do
  if ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.25
done
if [[ "${ready}" -ne 1 ]]; then
  echo "error: dodo-server not ready" >&2
  cat /tmp/dodo-server-p11-verify.log >&2 || true
  exit 1
fi

./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --no-helper \
  >/tmp/dodo-client-p11-verify.log 2>&1 &
CLIENT_PID=$!

echo "==> connect + icmp/tcp probes"
python3 - <<PY
import json, socket, sys, time

CONTROL = "/tmp/dodo-plus-client-p11-verify.sock"
TCP_DST = "127.0.0.1:${TCP_ECHO_PORT}"

def request(obj, timeout=20.0):
    deadline = time.time() + 15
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

st = request({"op": "connect"}, timeout=20.0)
if not st.get("connected"):
    print(f"error: connect failed: {st}", file=sys.stderr)
    sys.exit(1)
print("ok: connected")

icmp = request({"op": "debug_icmp_probe", "dst": "1.2.3.4"}, timeout=10.0)
if icmp.get("op") != "injected" or not icmp.get("reply_hex"):
    print(f"error: icmp probe failed: {icmp}", file=sys.stderr)
    sys.exit(1)
print(f"ok: icmp echo reply ({len(icmp['reply_hex'])//2} bytes)")

tcp = request(
    {"op": "debug_tcp_probe", "dst": TCP_DST, "payload": "ping-tcp"},
    timeout=15.0,
)
if tcp.get("op") != "injected" or not tcp.get("reply_hex"):
    print(f"error: tcp probe failed: {tcp}", file=sys.stderr)
    sys.exit(1)
print("ok: tcp probe echo")

print("P11 icmp+tcp stub OK")
PY
