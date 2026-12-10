#!/usr/bin/env bash
# U2: TcpRelay + device-bind unit tests. Live curl needs sudo / LaunchDaemon.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test -q -p dodo-core tcp_relay
cargo test -q -p dodo-core bind_device

if [[ "${DODO_U2_LIVE:-}" != "1" ]]; then
  echo "PASS: verify-u2-direct-tcp (unit). Set DODO_U2_LIVE=1 for sudo Capture + curl."
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: live U2 is macOS-only" >&2
  exit 1
fi

echo "Live U2: connect in rule mode, curl a CN HTTPS IP, watch QUIC bytes_up."
echo "Manual: mode=rule, GeoIP CN→DIRECT, curl -I https://<cn-ip>/ ; get_status bytes_up should stay flat."
exit 0
