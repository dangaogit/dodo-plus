#!/usr/bin/env bash
# P9 rules stub: cargo tests + control eval_rule (no network stack changes).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-p9-verify.sock"
STATE_DIR="$(mktemp -d)"
CLIENT_PID=""

cleanup() {
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  rm -f "${CONTROL_SOCK}"
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

echo "==> cargo test -p dodo-core -p dodo-bridge"
cargo test -p dodo-core -p dodo-bridge

echo "==> build dodo-client"
cargo build -q -p dodo-client

rm -f "${CONTROL_SOCK}"
DODO_STATE_DIR="${STATE_DIR}" ./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --no-helper \
  >/tmp/dodo-client-p9-verify.log 2>&1 &
CLIENT_PID=$!

echo "==> eval_rule assertions"
python3 - <<'PY'
import json, socket, sys, time

CONTROL = "/tmp/dodo-plus-client-p9-verify.sock"

def request(obj, timeout=10.0):
    deadline = time.time() + 10
    last = None
    while time.time() < deadline:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(CONTROL)
            s.sendall((json.dumps(obj) + "\n").encode())
            buf = b""
            while b"\n" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
            s.close()
            return json.loads(buf.split(b"\n", 1)[0].decode())
        except (FileNotFoundError, ConnectionRefusedError, OSError) as e:
            last = e
            time.sleep(0.1)
    print(f"error: control not ready: {last}", file=sys.stderr)
    sys.exit(1)

cases = [
    ({"op": "eval_rule", "domain": "www.example.com"}, "TUNNEL"),
    ({"op": "eval_rule", "domain": "ads.foo.bad"}, "REJECT"),
    ({"op": "eval_rule", "ip": "10.1.2.3"}, "DIRECT"),
    ({"op": "eval_rule", "ip": "1.2.3.4", "country": "CN"}, "DIRECT"),
    ({"op": "eval_rule", "domain": "no.match.example"}, "TUNNEL"),
]

for req, want in cases:
    res = request(req)
    if res.get("op") != "rule_result" or res.get("outbound") != want:
        print(f"error: {req} -> {res}, want outbound={want}", file=sys.stderr)
        sys.exit(1)
    print(f"ok: {req.get('domain') or req.get('ip')} -> {want}")

res = request({"op": "load_config", "path": "fixtures/stub-rules.yaml"})
if res.get("op") != "ok":
    print(f"error: load_config stub-rules.yaml failed: {res}", file=sys.stderr)
    sys.exit(1)
res = request({"op": "eval_rule", "domain": "no.match.example"})
if res.get("op") != "rule_result" or res.get("outbound") != "DIRECT":
    print(f"error: stub-rules.yaml expected DIRECT, got {res}", file=sys.stderr)
    sys.exit(1)
print("ok: stub-rules.yaml no.match.example -> DIRECT")

# Mode Global overrides unmatched fallback to TUNNEL while preserving LAN bypass.
ok = request({"op": "set_mode", "mode": "global"})
if ok.get("op") not in ("ok", "state"):
    # set_mode returns ok; some bridges map to state — accept either via raw sock
    pass
res = request({"op": "eval_rule", "domain": "no.match.example"})
if res.get("op") != "rule_result" or res.get("outbound") != "TUNNEL":
    print(f"error: global mode unmatched expected TUNNEL, got {res}", file=sys.stderr)
    sys.exit(1)
print("ok: mode=global no.match.example -> TUNNEL")

res = request({"op": "eval_rule", "ip": "10.1.2.3"})
if res.get("op") != "rule_result" or res.get("outbound") != "DIRECT":
    print(f"error: global mode private LAN expected DIRECT, got {res}", file=sys.stderr)
    sys.exit(1)
print("ok: mode=global 10.1.2.3 -> DIRECT")

request({"op": "set_mode", "mode": "off"})
res = request({"op": "eval_rule", "domain": "www.example.com"})
if res.get("op") != "rule_result" or res.get("outbound") != "DIRECT":
    print(f"error: off mode expected DIRECT, got {res}", file=sys.stderr)
    sys.exit(1)
print("ok: mode=off -> DIRECT")

print("P9 rules OK")
PY
