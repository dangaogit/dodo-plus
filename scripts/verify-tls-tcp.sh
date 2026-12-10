#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build -q -p dodo-client -p dodo-server
exec python3 scripts/verify-tls-tcp.py "$@"
