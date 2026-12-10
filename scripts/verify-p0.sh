#!/usr/bin/env bash
# P0 regression harness: Rust unit tests, rule demo, optional QUIC ping,
# and native oxiview UI headless check.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STATE_DIR="$(mktemp -d /tmp/dodo-p0-state-XXXXXX)"
export DODO_STATE_DIR="${STATE_DIR}"

echo "==> cargo test -p dodo-core"
cargo test -p dodo-core

echo "==> cargo test -p dodo-bridge"
cargo test -p dodo-bridge

echo "==> demo-domain (expect TUNNEL)"
cargo run -q -p dodo-client -- --demo-domain www.example.com | grep -q TUNNEL

# Optional QUIC slice: start server in background, --ping, then kill.
echo "==> optional QUIC ping"
SERVER_PID=""
cleanup_server() {
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
}
cleanup_all() {
  cleanup_server
  rm -rf "${STATE_DIR}"
}
trap cleanup_all EXIT

cargo run -q -p dodo-server &
SERVER_PID=$!
sleep 1
if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
  echo "error: dodo-server exited before ping" >&2
  exit 1
fi
cargo run -q -p dodo-client -- --ping --server 127.0.0.1:4433
echo "QUIC ping OK"
cleanup_server
SERVER_PID=""

echo "==> dodo-ui unit & headless render check"
cargo test -p dodo-ui
cargo run -q -p dodo-ui -- --headless

echo "P0 verify OK"
