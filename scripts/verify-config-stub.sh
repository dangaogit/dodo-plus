#!/usr/bin/env bash
# OpenVPN-like server+client profile stub verify (no sudo, no TUN, no bind).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SERVER_YAML=fixtures/profiles/server.stub.yaml
CLIENT_YAML=fixtures/profiles/client.stub.yaml

echo "==> cargo build"
cargo build -q -p dodo-core -p dodo-server -p dodo-client

echo "==> unit tests (profile)"
cargo test -q -p dodo-core profile:: -- --nocapture

echo "==> print examples"
./target/debug/dodo-server --print-example-config | grep -q 'kind: server'
./target/debug/dodo-client --print-example-profile | grep -q 'kind: client'

echo "==> verify server"
out=$(./target/debug/dodo-server --verify-config "${SERVER_YAML}")
echo "${out}"
echo "${out}" | grep -q '^ok listen='

echo "==> verify client"
out=$(./target/debug/dodo-client --verify-config "${CLIENT_YAML}")
echo "${out}"
echo "${out}" | grep -q '^ok remote='

echo "==> verify pair (server side)"
out=$(./target/debug/dodo-server --verify-config "${SERVER_YAML}" \
  --verify-client-config "${CLIENT_YAML}")
echo "${out}"
echo "${out}" | grep -q '^ok pair'

echo "==> verify pair (client side)"
out=$(./target/debug/dodo-client --verify-config "${CLIENT_YAML}" \
  --verify-server-config "${SERVER_YAML}")
echo "${out}"
echo "${out}" | grep -q '^ok pair'

echo "==> expect port mismatch failure"
bad=$(mktemp)
cat >"${bad}" <<'EOF'
kind: client
remote: 127.0.0.1:9999
alpn: dodo/0
rules_file: fixtures/stub-rules.yaml
EOF
if ./target/debug/dodo-server --verify-config "${SERVER_YAML}" \
  --verify-client-config "${bad}" >/tmp/dodo-pair-bad.out 2>/tmp/dodo-pair-bad.err; then
  echo "error: expected pair verify to fail" >&2
  exit 1
fi
rm -f "${bad}"
grep -qi 'port mismatch' /tmp/dodo-pair-bad.err /tmp/dodo-pair-bad.out

echo "==> profile drives demo-domain (no TUN)"
out=$(./target/debug/dodo-client --profile "${CLIENT_YAML}" --demo-domain example.com 2>/dev/null | tail -n1)
echo "demo => ${out}"
[[ "${out}" == "TUNNEL" ]]

echo "PASS: config stub verify"
