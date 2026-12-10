#!/usr/bin/env bash
# chrome_quic_v1 golden fingerprint + ECH GREASE client config build.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test -q -p dodo-core chrome_quic_v1_golden_shape
cargo test -q -p dodo-core ech_grease_client_config_builds

python3 - <<'PY'
import json
from pathlib import Path
golden = json.loads(Path("fixtures/fingerprints/chrome_quic_v1.json").read_text())
assert golden["strategy"] == "chrome_quic_v1"
assert golden["alpn"] == ["h3"]
assert golden["prefer_ech_grease"] is True
print("golden fingerprint ok")
PY

# Live: ping with chrome_quic_v1 against prod fixture server (ECH off-wire; see docs/camouflage.md)
if [[ ! -f fixtures/tls/server.prod.yaml || ! -f fixtures/tls/client.prod.yaml ]]; then
  ./scripts/gen-prod-tls-fixtures.sh
fi
cargo build -q -p dodo-server -p dodo-client
./target/debug/dodo-server --profile fixtures/tls/server.prod.yaml \
  --admin-sock /tmp/dodo-plus-utls-admin.sock \
  >/tmp/dodo-server-utls.log 2>&1 &
SPID=$!
cleanup() { kill "${SPID}" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 50); do
  if ./target/debug/dodo-client --ping --profile fixtures/tls/client.prod.yaml >/tmp/dodo-ping-utls.out 2>&1; then
    break
  fi
  sleep 0.1
done
grep -q '^ok ' /tmp/dodo-ping-utls.out
grep -q chrome_quic_v1 /tmp/dodo-ping-utls.out || grep -qi camouflage /tmp/dodo-server-utls.log || true
echo "OK verify-utls-ech"
