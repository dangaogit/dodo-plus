#!/usr/bin/env bash
# P6 mock regression: helper records DNS hijack + host route on connect.
# Uses local dodo-server (no Docker required).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-p6-verify.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-p6-verify.sock"
QUIC_ADDR="127.0.0.1:4433"
SERVER_PID=""
HELPER_PID=""
CLIENT_PID=""

cleanup() {
  for pid in "${CLIENT_PID}" "${HELPER_PID}" "${SERVER_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  rm -f "${CONTROL_SOCK}" "${HELPER_SOCK}"
}
trap cleanup EXIT

echo "==> cargo test -p dodo-core -p dodo-bridge -p dodo-helper"
cargo test -p dodo-core -p dodo-bridge -p dodo-helper

echo "==> build bins"
cargo build -q -p dodo-server -p dodo-helper -p dodo-client

# Free 4433 if a previous docker/server holds it.
if lsof -nP -iUDP:4433 >/dev/null 2>&1; then
  echo "note: UDP 4433 busy — trying local server anyway; stop Docker if connect fails"
fi

rm -f "${HELPER_SOCK}" "${CONTROL_SOCK}"
./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp \
  >/tmp/dodo-server-p6-verify.log 2>&1 &
SERVER_PID=$!
./target/debug/dodo-helper --sock "${HELPER_SOCK}" --mock-tun \
  >/tmp/dodo-helper-p6-verify.log 2>&1 &
HELPER_PID=$!

ready=0
for _ in $(seq 1 40); do
  if cargo run -q -p dodo-client -- --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.25
done
if [[ "${ready}" -ne 1 ]]; then
  echo "error: dodo-server not ready on ${QUIC_ADDR}" >&2
  cat /tmp/dodo-server-p6-verify.log >&2 || true
  exit 1
fi

./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  >/tmp/dodo-client-p6-verify.log 2>&1 &
CLIENT_PID=$!

echo "==> connect + get_netcfg"
python3 - <<'PY'
import json, socket, sys, time

CONTROL = "/tmp/dodo-plus-client-p6-verify.sock"

def request(obj, timeout=20.0):
    deadline = time.time() + 10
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
if not st.get("connected") or st.get("tun_name") != "mock0":
    print(f"error: connect failed: {st}", file=sys.stderr)
    sys.exit(1)

cfg = request({"op": "get_netcfg"})
if cfg.get("op") != "netcfg" or not cfg.get("mock"):
    print(f"error: expected mock netcfg, got: {cfg}", file=sys.stderr)
    sys.exit(1)
dns = cfg.get("dns") or {}
routes = cfg.get("routes") or []
if "mock-iface" not in dns or "127.0.0.1" not in dns["mock-iface"]:
    print(f"error: dns hijack missing: {cfg}", file=sys.stderr)
    sys.exit(1)
if "127.0.0.1" not in routes:
    print(f"error: server host route missing: {cfg}", file=sys.stderr)
    sys.exit(1)

disc = request({"op": "disconnect"})
if disc.get("connected"):
    print(f"error: disconnect failed: {disc}", file=sys.stderr)
    sys.exit(1)

cfg2 = request({"op": "get_netcfg"})
dns2 = cfg2.get("dns") or {}
routes2 = cfg2.get("routes") or []
if "mock-iface" in dns2:
    print(f"error: dns should be restored/cleared: {cfg2}", file=sys.stderr)
    sys.exit(1)
if "127.0.0.1" in routes2:
    print(f"error: route should be removed: {cfg2}", file=sys.stderr)
    sys.exit(1)

print("P6 mock netcfg OK:", json.dumps({"dns_on_connect": dns, "routes_on_connect": routes}))
PY

echo "P6 mock verify OK"
