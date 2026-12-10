#!/usr/bin/env bash
# P2 mock regression: helper --mock-tun + client connect → tun_name=mock0 (no sudo).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-p2-verify.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-p2-verify.sock"
STATE_DIR="$(mktemp -d /tmp/dodo-p2-state-XXXXXX)"
export DODO_STATE_DIR="${STATE_DIR}"
# Distinct from verify-p1 default so both can run concurrently.
QUIC_ADDR="127.0.0.1:4434"
SERVER_PID=""
CLIENT_PID=""
HELPER_PID=""

cleanup() {
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  if [[ -n "${HELPER_PID}" ]] && kill -0 "${HELPER_PID}" 2>/dev/null; then
    kill "${HELPER_PID}" 2>/dev/null || true
    wait "${HELPER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -f "${CONTROL_SOCK}" "${HELPER_SOCK}"
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

echo "==> cargo test -p dodo-core"
cargo test -p dodo-core

echo "==> cargo test -p dodo-bridge"
cargo test -p dodo-bridge

echo "==> cargo test -p dodo-helper"
cargo test -p dodo-helper

echo "==> cargo test -p dodo-client"
cargo test -p dodo-client

echo "==> build process binaries before readiness deadlines"
cargo build --locked -p dodo-client -p dodo-helper -p dodo-server

rm -f "${HELPER_SOCK}" "${CONTROL_SOCK}"

echo "==> start dodo-helper --mock-tun (${HELPER_SOCK})"
cargo run -q -p dodo-helper -- --sock "${HELPER_SOCK}" --mock-tun &
HELPER_PID=$!

echo "==> wait for helper sock"
for _ in $(seq 1 50); do
  if [[ -S "${HELPER_SOCK}" ]]; then
    break
  fi
  if ! kill -0 "${HELPER_PID}" 2>/dev/null; then
    echo "error: dodo-helper exited before sock appeared" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ ! -S "${HELPER_SOCK}" ]]; then
  echo "error: helper sock not ready: ${HELPER_SOCK}" >&2
  exit 1
fi

echo "==> start dodo-server (${QUIC_ADDR})"
cargo run -q -p dodo-server -- --listen "${QUIC_ADDR}" &
SERVER_PID=$!
sleep 1
if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
  echo "error: dodo-server exited before client start" >&2
  exit 1
fi

echo "==> start dodo-client (control=${CONTROL_SOCK} helper=${HELPER_SOCK})"
cargo run -q -p dodo-client -- \
  --control-sock "${CONTROL_SOCK}" \
  --helper-sock "${HELPER_SOCK}" \
  --server "${QUIC_ADDR}" &
CLIENT_PID=$!

echo "==> wait for control sock"
for _ in $(seq 1 50); do
  if [[ -S "${CONTROL_SOCK}" ]]; then
    break
  fi
  if ! kill -0 "${CLIENT_PID}" 2>/dev/null; then
    echo "error: dodo-client exited before sock appeared" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ ! -S "${CONTROL_SOCK}" ]]; then
  echo "error: control sock not ready: ${CONTROL_SOCK}" >&2
  exit 1
fi

echo "==> connect + get_state (expect connected=true, tun_name=mock0)"
CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY'
import json
import os
import socket
import sys

sock_path = os.environ["CONTROL_SOCK"]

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
if state.get("tun_name") != "mock0":
    print(f"error: expected tun_name=mock0, got: {state}", file=sys.stderr)
    sys.exit(1)
print("P2 mock connect OK:", json.dumps(state))

disconnect = request("disconnect")
if disconnect.get("op") == "error":
    print(f"error: disconnect failed: {disconnect}", file=sys.stderr)
    sys.exit(1)
print("control disconnect OK")
PY

echo "==> tear down"
cleanup
SERVER_PID=""
CLIENT_PID=""
HELPER_PID=""

echo "P2 mock verify OK"
