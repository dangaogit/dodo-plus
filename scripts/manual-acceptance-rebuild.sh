#!/usr/bin/env bash
# One-shot: kill stale procs → build pure-Rust bins (server/client/helper/ui) → Docker up → launch dodo-plus.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

COMPOSE=(docker compose -f deploy/docker/docker-compose.yml)
SKIP_DOCKER=0
SKIP_OPEN=0
NO_BUILD_DOCKER=0

usage() {
  cat <<'EOF'
Usage: ./scripts/manual-acceptance-rebuild.sh [options]

  --skip-docker     Do not touch Docker (reuse whatever is already up)
  --skip-open       Build only; do not launch dodo-plus UI
  --no-build-docker Compose up without --build (faster if image unchanged)
  -h, --help        Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-docker) SKIP_DOCKER=1 ;;
    --skip-open) SKIP_OPEN=1 ;;
    --no-build-docker) NO_BUILD_DOCKER=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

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

echo "==> kill stale UI / client / helper / local server"
"$ROOT/scripts/cleanup-dodo-plus.sh"
pkill -x dodo-plus 2>/dev/null || true
pkill -x dodo-server 2>/dev/null || true

echo "==> cargo build (server/client/helper/ui)"
cargo build -p dodo-server -p dodo-client -p dodo-helper -p dodo-ui

if [[ "${SKIP_DOCKER}" -eq 0 ]]; then
  echo "==> docker compose up"
  if [[ "${NO_BUILD_DOCKER}" -eq 1 ]]; then
    "${COMPOSE[@]}" up -d
  else
    "${COMPOSE[@]}" up -d --build
  fi
  echo "==> wait for udp-echo / tcp-echo"
  UDP_IP="$(resolve_ip udp-echo)" || { echo "udp-echo not ready" >&2; exit 1; }
  TCP_IP="$(resolve_ip tcp-echo)" || { echo "tcp-echo not ready" >&2; exit 1; }
else
  echo "==> skip docker; resolve echo IPs if present"
  UDP_IP="$(resolve_ip udp-echo 2>/dev/null || true)"
  TCP_IP="$(resolve_ip tcp-echo 2>/dev/null || true)"
fi

UDP_PROBE="${UDP_IP:-<unknown>}:12345"
TCP_PROBE="${TCP_IP:-<unknown>}:23456"

if [[ "${SKIP_OPEN}" -eq 0 ]]; then
  echo "==> launch native oxiview UI"
  "$ROOT/target/debug/dodo-plus" &
fi

echo ""
echo "=========================================="
echo "  一键重建完成"
echo "=========================================="
echo "UI:   $ROOT/target/debug/dodo-plus"
echo "udp:  ${UDP_PROBE}"
echo "tcp:  ${TCP_PROBE}"
