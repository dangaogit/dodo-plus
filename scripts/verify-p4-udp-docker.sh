#!/usr/bin/env bash
# P4 Docker regression: UDP egress via sidecar echo + host debug_inject.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-p4-verify.sock"
COMPOSE_FILE="deploy/docker/docker-compose.yml"
QUIC_ADDR="127.0.0.1:4433"
UDP_ECHO_PORT=12345
PAYLOAD="ping"
CLIENT_PID=""
COMPOSE_UP=0

cleanup() {
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  CLIENT_PID=""
  if [[ "${COMPOSE_UP}" -eq 1 ]]; then
    docker compose -f "${COMPOSE_FILE}" down --remove-orphans >/dev/null 2>&1 || true
    COMPOSE_UP=0
  fi
  rm -f "${CONTROL_SOCK}"
}
trap cleanup EXIT

echo "==> cargo test -p dodo-core -p dodo-bridge"
cargo test -p dodo-core -p dodo-bridge

echo "==> docker compose up -d --build"
docker compose -f "${COMPOSE_FILE}" up -d --build
COMPOSE_UP=1

echo "==> wait for udp-echo container IP"
ECHO_IP=""
for _ in $(seq 1 60); do
  CID="$(docker compose -f "${COMPOSE_FILE}" ps -q udp-echo 2>/dev/null || true)"
  if [[ -n "${CID}" ]]; then
    ECHO_IP="$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CID}" 2>/dev/null || true)"
    # Prefer first non-empty IPv4-looking address if multiple networks.
    ECHO_IP="$(printf '%s\n' ${ECHO_IP} | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print; exit}')"
  fi
  if [[ -n "${ECHO_IP}" ]]; then
    break
  fi
  sleep 1
done
if [[ -z "${ECHO_IP}" ]]; then
  echo "error: could not resolve udp-echo container IP" >&2
  docker compose -f "${COMPOSE_FILE}" ps >&2 || true
  docker compose -f "${COMPOSE_FILE}" logs --tail 40 >&2 || true
  exit 1
fi
echo "udp-echo IP: ${ECHO_IP}:${UDP_ECHO_PORT}"

echo "==> wait for dodo-server (${QUIC_ADDR})"
ready=0
for _ in $(seq 1 90); do
  if cargo run -q -p dodo-client -- --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "${ready}" -ne 1 ]]; then
  echo "error: dodo-server not ready on ${QUIC_ADDR} after 90s" >&2
  docker compose -f "${COMPOSE_FILE}" logs --tail 80 >&2 || true
  exit 1
fi
echo "server ping OK"

echo "==> build UDP probe hex (dst=${ECHO_IP}:${UDP_ECHO_PORT} payload=${PAYLOAD})"
PROBE_HEX="$(cargo run -q -p dodo-core --example make_udp_hex -- "${ECHO_IP}" "${UDP_ECHO_PORT}" "${PAYLOAD}")"
if [[ -z "${PROBE_HEX}" ]]; then
  echo "error: make_udp_hex produced empty output" >&2
  exit 1
fi
echo "probe hex length: ${#PROBE_HEX}"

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

echo "==> connect + debug_inject UDP probe"
CONTROL_SOCK="${CONTROL_SOCK}" PROBE_HEX="${PROBE_HEX}" PAYLOAD="${PAYLOAD}" python3 - <<'PY'
import json
import os
import socket
import sys

sock_path = os.environ["CONTROL_SOCK"]
probe_hex = os.environ["PROBE_HEX"].strip()
payload = os.environ["PAYLOAD"]

def request(payload_obj: dict) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
        s.sendall((json.dumps(payload_obj) + "\n").encode())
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

inject = request({"op": "debug_inject", "hex": probe_hex})
if inject.get("op") != "injected":
    print(f"error: expected debug_inject injected, got: {inject}", file=sys.stderr)
    sys.exit(1)
reply_hex = inject.get("reply_hex") or ""
if not reply_hex:
    print(f"error: missing reply_hex: {inject}", file=sys.stderr)
    sys.exit(1)
try:
    reply = bytes.fromhex(reply_hex)
except ValueError as e:
    print(f"error: bad reply_hex: {e}: {inject}", file=sys.stderr)
    sys.exit(1)
if payload.encode() not in reply:
    print(
        f"error: reply does not contain payload {payload!r}; reply_hex={reply_hex}",
        file=sys.stderr,
    )
    sys.exit(1)
print("debug_inject UDP OK:", json.dumps({"op": "injected", "reply_len": len(reply), "payload": payload}))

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

echo "P4 udp docker verify OK"
