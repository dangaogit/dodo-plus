#!/usr/bin/env bash
# Prepare Docker server + print manual acceptance hints for the native oxiview desktop client.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

COMPOSE=(docker compose -f deploy/docker/docker-compose.yml)

echo "==> build Rust bins"
cargo build -p dodo-server -p dodo-client -p dodo-helper -p dodo-ui

echo "==> docker compose up (dodo-server + udp-echo + tcp-echo)"
"${COMPOSE[@]}" up -d --build

resolve_ip() {
  local svc=$1
  for _ in $(seq 1 60); do
    cid=$("${COMPOSE[@]}" ps -q "$svc" || true)
    if [[ -n "${cid}" ]]; then
      ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$cid" 2>/dev/null || true)
      ip=$(printf '%s\n' ${ip} | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print; exit}')
      if [[ -n "${ip}" ]]; then
        echo "$ip"
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

echo "==> wait for udp-echo / tcp-echo"
UDP_IP="$(resolve_ip udp-echo)" || { echo "udp-echo not ready" >&2; exit 1; }
TCP_IP="$(resolve_ip tcp-echo)" || { echo "tcp-echo not ready" >&2; exit 1; }

UDP_PROBE="${UDP_IP}:12345"
TCP_PROBE="${TCP_IP}:23456"

echo ""
echo "=========================================="
echo "  手工验收就绪"
echo "=========================================="
echo "udp-echo dst:  ${UDP_PROBE}"
echo "tcp-echo dst:  ${TCP_PROBE}"
echo ""
echo "1) 启动桌面 UI（连接正在运行的 dodo-client 控制套接字）:"
echo "   cargo run -p dodo-ui"
echo ""
echo "2) 收尾:"
echo "   ${COMPOSE[*]} down"
echo ""
echo "PROBE_DST=${UDP_PROBE}"
echo "TCP_PROBE_DST=${TCP_PROBE}"
