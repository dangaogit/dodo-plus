#!/usr/bin/env bash
# P5 Docker regression: TCP relay via sidecar echo + host debug_tcp_probe.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-p5-verify.sock"
COMPOSE_FILE="deploy/docker/docker-compose.yml"
QUIC_ADDR="127.0.0.1:4433"
TCP_ECHO_PORT=23456
PAYLOAD="ping-tcp"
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

echo "==> cargo test -p dodo-core -p dodo-bridge -p dodo-server"
cargo test -p dodo-core -p dodo-bridge -p dodo-server

echo "==> docker compose up -d --build"
docker compose -f "${COMPOSE_FILE}" up -d --build
COMPOSE_UP=1

echo "==> wait for tcp-echo container IP"
ECHO_IP=""
for _ in $(seq 1 60); do
  CID="$(docker compose -f "${COMPOSE_FILE}" ps -q tcp-echo 2>/dev/null || true)"
  if [[ -n "${CID}" ]]; then
    ECHO_IP="$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CID}" 2>/dev/null || true)"
    ECHO_IP="$(printf '%s\n' ${ECHO_IP} | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print; exit}')"
  fi
  if [[ -n "${ECHO_IP}" ]]; then
    break
  fi
  sleep 1
done
if [[ -z "${ECHO_IP}" ]]; then
  echo "error: could not resolve tcp-echo container IP" >&2
  docker compose -f "${COMPOSE_FILE}" ps >&2 || true
  docker compose -f "${COMPOSE_FILE}" logs --tail 40 >&2 || true
  exit 1
fi
echo "tcp-echo IP: ${ECHO_IP}:${TCP_ECHO_PORT}"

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

echo "==> cargo build -p dodo-client"
cargo build -q -p dodo-client

rm -f "${CONTROL_SOCK}"
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --no-helper \
  >/tmp/dodo-client-p5-verify.log 2>&1 &
CLIENT_PID=$!

echo "==> connect + debug_tcp_probe"
python3 - <<PY
import json, socket, sys, time

sock_path = "${CONTROL_SOCK}"
dst = "${ECHO_IP}:${TCP_ECHO_PORT}"
payload = "${PAYLOAD}"

def request(obj, timeout=20.0):
    deadline = time.time() + 10
    last_err = None
    while time.time() < deadline:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(sock_path)
            s.sendall((json.dumps(obj) + "\n").encode())
            buf = b""
            while b"\n" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
            s.close()
            line = buf.split(b"\n", 1)[0].decode()
            return json.loads(line)
        except (FileNotFoundError, ConnectionRefusedError, OSError) as e:
            last_err = e
            time.sleep(0.1)
    print(f"error: control sock not ready: {last_err}", file=sys.stderr)
    sys.exit(1)

pong = request({"op": "ping"})
if pong.get("op") != "pong":
    print(f"error: expected pong, got: {pong}", file=sys.stderr)
    sys.exit(1)

st = request({"op": "connect"}, timeout=20.0)
if not st.get("connected"):
    print(f"error: connect failed: {st}", file=sys.stderr)
    sys.exit(1)

probe = request({"op": "debug_tcp_probe", "dst": dst, "payload": payload}, timeout=20.0)
if probe.get("op") != "injected" or "reply_hex" not in probe:
    print(f"error: expected debug_tcp_probe injected, got: {probe}", file=sys.stderr)
    sys.exit(1)

reply_hex = probe["reply_hex"]
# payload ascii as hex
want = payload.encode().hex()
if want not in reply_hex:
    print(f"error: payload hex {want} not in reply_hex {reply_hex}", file=sys.stderr)
    sys.exit(1)

print("debug_tcp_probe OK:", json.dumps({"op": "injected", "dst": dst, "payload": payload, "reply_len": len(reply_hex) // 2}))
PY

echo "P5 TCP Docker verify OK"
