#!/usr/bin/env bash
# #9 one-click VPN product checks.
# Without sudo TTY: structural/dry checks only.
# With sudo: runs scripts/one-click-vpn.sh --verify
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> docs + script wiring present"
rg -n 'DODO_ONE_CLICK_VPN|127\.0\.0\.1:53' \
  docs/one-click-vpn.md \
  scripts/one-click-vpn.sh

echo "==> build binaries"
cargo build -q -p dodo-server -p dodo-helper -p dodo-client -p dodo-dns-stub -p dodo-ui

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "skip live verify (non-macOS)"
  echo "PASS: verify-one-click-vpn (#9 dry)"
  exit 0
fi

if ! sudo -n true 2>/dev/null; then
  echo "skip live verify (no passwordless sudo); scripts + binaries still wired"
  echo "PASS: verify-one-click-vpn (#9 dry)"
  exit 0
fi

./scripts/one-click-vpn.sh --verify
echo "PASS: verify-one-click-vpn (#9 live)"
