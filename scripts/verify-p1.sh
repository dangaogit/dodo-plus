#!/usr/bin/env bash
# P1 regression harness: Rust tests, control-sock connect path, and dodo-ui headless check.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SOCK="/tmp/dodo-plus-client-verify.sock"
STATE_DIR="$(mktemp -d /tmp/dodo-p1-state-XXXXXX)"
export DODO_STATE_DIR="${STATE_DIR}"
SERVER_PID=""
CLIENT_PID=""

cleanup() {
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -f "${SOCK}"
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

echo "==> cargo test -p dodo-core"
cargo test -p dodo-core

echo "==> cargo test -p dodo-bridge"
cargo test -p dodo-bridge

echo "==> build process binaries before readiness deadlines"
cargo build --locked -p dodo-client -p dodo-server -p dodo-ui

echo "==> start dodo-server (127.0.0.1:4433)"
cargo run -q -p dodo-server -- --listen 127.0.0.1:4433 &
SERVER_PID=$!
sleep 1
if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
  echo "error: dodo-server exited before client start" >&2
  exit 1
fi

rm -f "${SOCK}"
echo "==> start dodo-client (--control-sock ${SOCK})"
cargo run -q -p dodo-client -- --no-helper --control-sock "${SOCK}" --server 127.0.0.1:4433 &
CLIENT_PID=$!

echo "==> wait for control sock"
for _ in $(seq 1 50); do
  if [[ -S "${SOCK}" ]]; then
    break
  fi
  if ! kill -0 "${CLIENT_PID}" 2>/dev/null; then
    echo "error: dodo-client exited before sock appeared" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ ! -S "${SOCK}" ]]; then
  echo "error: control sock not ready: ${SOCK}" >&2
  exit 1
fi

echo "==> connect + get_state (expect connected=true)"
python3 - <<'PY'
import json
import socket
import sys

sock_path = "/tmp/dodo-plus-client-verify.sock"

def request(op: str) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
        s.sendall((json.dumps({"op": op}) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    line = buf.decode().splitlines()[0]
    return json.loads(line)

connect = request("connect")
if connect.get("op") == "error":
    print(f"error: connect failed: {connect}", file=sys.stderr)
    sys.exit(1)

state = request("get_state")
if state.get("op") != "state" or state.get("connected") is not True:
    print(f"error: expected connected=true, got: {state}", file=sys.stderr)
    sys.exit(1)
print("control connect OK:", json.dumps(state))

disconnect = request("disconnect")
if disconnect.get("op") == "error":
    print(f"error: disconnect failed: {disconnect}", file=sys.stderr)
    sys.exit(1)
print("control disconnect OK")
PY

echo "==> tear down server/client"
cleanup
SERVER_PID=""
CLIENT_PID=""

echo "==> dodo-ui headless check"
cargo run -q -p dodo-ui -- --headless

echo "P1 verify OK"
