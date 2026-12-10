#!/usr/bin/env bash
# Stub suite for backlog items 2–8 (no sudo / no TUN / no system DNS hijack).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STATE_DIR="$(mktemp -d)"
export DODO_STATE_DIR="${STATE_DIR}"
HPID=""
CPID=""
cleanup() {
  for pid in "${CPID}" "${HPID}"; do
    [[ -n "${pid}" ]] && kill "${pid}" 2>/dev/null || true
  done
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

echo "==> S2/S8 unit: dodo-core (rules + camouflage + profile)"
cargo test -q -p dodo-core

echo "==> S4 unit: helper peercred"
cargo test -q -p dodo-helper peercred

echo "==> S5 unit: session registry"
cargo test -q -p dodo-server session_registry

echo "==> S3 unit: dns stub fake-ip"
cargo test -q -p dodo-dns-stub

echo "==> config profile stub"
./scripts/verify-config-stub.sh

echo "==> S7 oxiview headless UI check"
cargo run -q -p dodo-ui -- --headless

echo "==> S2 control: load/reload/export (mock helper, no TUN)"
HELPER_SOCK=/tmp/dodo-plus-helper-stub-suite.sock
CONTROL_SOCK=/tmp/dodo-plus-client-stub-suite.sock
rm -f "${HELPER_SOCK}" "${CONTROL_SOCK}"
./target/debug/dodo-helper --sock "${HELPER_SOCK}" --mock-tun --replace \
  >/tmp/dodo-helper-stub-suite.log 2>&1 &
HPID=$!
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --helper-sock "${HELPER_SOCK}" \
  --server 127.0.0.1:4433 \
  --no-helper \
  --dns-stub 127.0.0.1:15353 \
  --replace \
  >/tmp/dodo-client-stub-suite.log 2>&1 &
CPID=$!
for _ in $(seq 1 40); do [[ -S "${CONTROL_SOCK}" ]] && break; sleep 0.05; done

CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY'
import json, os, socket, sys
path = os.environ["CONTROL_SOCK"]

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(path)
    s.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        buf += s.recv(65536)
    s.close()
    return json.loads(buf.split(b"\n", 1)[0])

r = req({"op": "load_config", "path": "fixtures/stub-rules.yaml"})
assert r.get("op") == "ok", r
r = req({"op": "get_config_yaml"})
assert r.get("op") == "config_yaml" and "mode:" in r.get("yaml", ""), r
r = req({"op": "reload_config"})
assert r.get("op") == "ok", r
r = req({"op": "put_config_yaml", "yaml": open("fixtures/stub-rules.yaml").read()})
assert r.get("op") == "ok", r
r = req({"op": "get_status"})
assert r.get("op") == "status" and "can_reconnect" in r, r
r = req({"op": "eval_rule", "domain": "example.com"})
assert r.get("outbound") == "TUNNEL", r
print("control ops ok")
PY

echo "==> S2 product: put + hot-reload"
./scripts/verify-config-product.sh

echo "==> S8 camouflage env (noop dial path compiles)"
DODO_CAMOUFLAGE=sni_hint:www.example.com cargo build -q -p dodo-client

echo "==> rule-mode DNS host-route pave (mock helper)"
./scripts/verify-rule-dns-pave.sh

echo "PASS: stub suite 2–8"
