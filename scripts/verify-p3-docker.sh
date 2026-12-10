#!/usr/bin/env bash
# P3 Docker regression: frame tests + Compose server + host client debug_inject.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-p3-verify.sock"
COMPOSE_FILE="deploy/docker/docker-compose.yml"
COMPOSE_ECHO="deploy/docker/docker-compose.echo.yml"
QUIC_ADDR="127.0.0.1:4433"
CLIENT_PID=""
COMPOSE_UP=0

cleanup() {
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  CLIENT_PID=""
  if [[ "${COMPOSE_UP}" -eq 1 ]]; then
    docker compose -f "${COMPOSE_FILE}" -f "${COMPOSE_ECHO}" down --remove-orphans >/dev/null 2>&1 || true
    COMPOSE_UP=0
  fi
  rm -f "${CONTROL_SOCK}"
}
trap cleanup EXIT

echo "==> cargo test -p dodo-core"
cargo test -p dodo-core

echo "==> docker compose up -d --build (echo datapath)"
docker compose -f "${COMPOSE_FILE}" -f "${COMPOSE_ECHO}" up -d --build
COMPOSE_UP=1

echo "==> wait for dodo-server (${QUIC_ADDR})"
ready=0
for _ in $(seq 1 60); do
  if cargo run -q -p dodo-client -- --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "${ready}" -ne 1 ]]; then
  echo "error: dodo-server not ready on ${QUIC_ADDR} after 60s" >&2
  docker compose -f "${COMPOSE_FILE}" -f "${COMPOSE_ECHO}" logs --tail 50 >&2 || true
  exit 1
fi
echo "server ping OK"

rm -f "${CONTROL_SOCK}"
echo "==> start dodo-client (--no-helper control=${CONTROL_SOCK})"
cargo run -q -p dodo-client -- \
  --no-helper \
  --control-sock "${CONTROL_SOCK}" \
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

echo "==> connect + debug_inject (tiny IPv4 stub)"
CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY'
import json
import os
import socket
import sys

sock_path = os.environ["CONTROL_SOCK"]
# Minimal 20-byte IPv4 header stub (v4/IHL5, len=20, TTL=64, 127.0.0.1→127.0.0.1)
IPV4_STUB_HEX = "4500001400000000400000007f0000017f000001"

def request(payload: dict) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
        s.sendall((json.dumps(payload) + "\n").encode())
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

connect = request({"op": "connect"})
if connect.get("op") == "error":
    print(f"error: connect failed: {connect}", file=sys.stderr)
    sys.exit(1)

inject = request({"op": "debug_inject", "hex": IPV4_STUB_HEX})
if inject.get("op") != "injected":
    print(f"error: expected debug_inject injected, got: {inject}", file=sys.stderr)
    sys.exit(1)
if inject.get("reply_hex", "").lower() != IPV4_STUB_HEX.lower():
    print(f"error: echo mismatch: {inject}", file=sys.stderr)
    sys.exit(1)
print("debug_inject OK:", json.dumps(inject))

disconnect = request({"op": "disconnect"})
if disconnect.get("op") == "error":
    print(f"error: disconnect failed: {disconnect}", file=sys.stderr)
    sys.exit(1)
print("control disconnect OK")
PY

echo "==> tear down client + compose"
cleanup
CLIENT_PID=""
COMPOSE_UP=0

echo "P3 docker verify OK"
