#!/usr/bin/env bash
# #2 Rules/config productization: put_config_yaml + file mtime hot-reload.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STATE_DIR="$(mktemp -d)"
export DODO_STATE_DIR="${STATE_DIR}"
HPID=""
CPID=""
WATCH_CFG=""
cleanup() {
  for pid in "${CPID}" "${HPID}"; do
    [[ -n "${pid}" ]] && kill "${pid}" 2>/dev/null || true
  done
  [[ -n "${WATCH_CFG}" ]] && rm -f "${WATCH_CFG}"
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

cargo build -q -p dodo-helper -p dodo-client

HELPER_SOCK=/tmp/dodo-plus-helper-config-product.sock
CONTROL_SOCK=/tmp/dodo-plus-client-config-product.sock
WATCH_CFG="$(mktemp /tmp/dodo-plus-config-watch.XXXXXX.yaml)"
rm -f "${HELPER_SOCK}" "${CONTROL_SOCK}"
cp fixtures/stub-rules.yaml "${WATCH_CFG}"

./target/debug/dodo-helper --sock "${HELPER_SOCK}" --mock-tun --replace \
  >/tmp/dodo-helper-config-product.log 2>&1 &
HPID=$!
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --helper-sock "${HELPER_SOCK}" \
  --server 127.0.0.1:4433 \
  --no-helper \
  --replace \
  >/tmp/dodo-client-config-product.log 2>&1 &
CPID=$!
for _ in $(seq 1 40); do [[ -S "${CONTROL_SOCK}" ]] && break; sleep 0.05; done
[[ -S "${CONTROL_SOCK}" ]] || { echo "control sock missing"; exit 1; }

CONTROL_SOCK="${CONTROL_SOCK}" WATCH_CFG="${WATCH_CFG}" python3 - <<'PY'
import json, os, socket, time, sys

path = os.environ["CONTROL_SOCK"]
watch = os.environ["WATCH_CFG"]

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(path)
    s.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf.split(b"\n", 1)[0])

r = req({"op": "load_config", "path": watch})
assert r.get("op") == "ok", r
r = req({"op": "eval_rule", "domain": "example.com"})
assert r.get("outbound") == "TUNNEL", r

# Inline put (editor apply) changes rules without dropping watch path.
put_yaml = """mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
  - name: REJECT
    type: reject
rules:
  - domain: put.fixture.test
    outbound: TUNNEL
  - domain: example.com
    outbound: DIRECT
"""
r = req({"op": "put_config_yaml", "yaml": put_yaml})
assert r.get("op") == "ok", r
r = req({"op": "eval_rule", "domain": "put.fixture.test"})
assert r.get("outbound") == "TUNNEL", r
r = req({"op": "eval_rule", "domain": "example.com"})
assert r.get("outbound") == "DIRECT", r
r = req({"op": "get_config_yaml"})
assert r.get("op") == "config_yaml" and "put.fixture.test" in r.get("yaml", ""), r

# File mtime hot-reload: rewrite watch file; poll until example.com → TUNNEL again.
hot = open(watch).read()
hot = hot.replace("domain: example.com\n    outbound: TUNNEL",
                  "domain: example.com\n    outbound: REJECT")
# Ensure content change is detectable even if replace above no-ops on already-mutated file.
with open(watch, "w") as f:
    f.write("""mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
  - name: REJECT
    type: reject
rules:
  - domain: example.com
    outbound: REJECT
  - domain: hot.fixture.test
    outbound: TUNNEL
""")
# bump mtime explicitly
os.utime(watch, None)

deadline = time.time() + 5.0
got = None
while time.time() < deadline:
    r = req({"op": "eval_rule", "domain": "example.com"})
    got = r.get("outbound")
    if got == "REJECT":
        break
    time.sleep(0.2)
assert got == "REJECT", f"hot-reload failed, outbound={got!r}"
r = req({"op": "eval_rule", "domain": "hot.fixture.test"})
assert r.get("outbound") == "TUNNEL", r

# Explicit reload still works.
r = req({"op": "reload_config"})
assert r.get("op") == "ok", r
print("config productization ok")
PY

echo "PASS: verify-config-product (#2)"
