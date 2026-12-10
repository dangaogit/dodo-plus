#!/usr/bin/env bash
# #8 QUIC camouflage strategies: unit + live dial under each DODO_CAMOUFLAGE.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test -q -p dodo-core camouflage
cargo build -q -p dodo-server -p dodo-client

LISTEN=127.0.0.1:4455
./target/debug/dodo-server --listen "${LISTEN}" >/tmp/dodo-server-camouflage.log 2>&1 &
SPID=$!
cleanup() { kill "${SPID}" 2>/dev/null || true; }
trap cleanup EXIT
sleep 0.3

for spec in noop sni_hint:www.example.com http_lookalike:www.cloudflare.com; do
  echo "==> dial with DODO_CAMOUFLAGE=${spec}"
  DODO_CAMOUFLAGE="${spec}" ./target/debug/dodo-client --server "${LISTEN}" --ping \
    | grep -q '^ok '
done

echo "PASS: verify-camouflage (#8)"
