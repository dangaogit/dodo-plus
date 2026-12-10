#!/usr/bin/env bash
# U1: rule-mode Capture (0/1) + no DNS pave by default (mock helper, no sudo).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test -q -p dodo-core classify
cargo test -q -p dodo-core geoip
cargo test -q -p dodo-core dns_ident
cargo test -q -p dodo-core sni
cargo test -q -p dodo-client delivery
cargo test -q -p dodo-client dns_pave
cargo test -q -p dodo-client direct_bind

cargo build -q -p dodo-helper -p dodo-client -p dodo-server

HELPER=/tmp/dodo-plus-helper-u1.sock
CONTROL=/tmp/dodo-plus-client-u1.sock
LISTEN=127.0.0.1:4471
rm -f "${HELPER}" "${CONTROL}"

./target/debug/dodo-server --listen "${LISTEN}" >/tmp/dodo-server-u1.log 2>&1 &
SPID=$!
./target/debug/dodo-helper --sock "${HELPER}" --mock-tun --replace \
  >/tmp/dodo-helper-u1.log 2>&1 &
HPID=$!
DODO_ROUTE_DEST=198.51.100.99 DODO_ROUTE_GATEWAY=10.0.0.1 \
./target/debug/dodo-client \
  --control-sock "${CONTROL}" \
  --helper-sock "${HELPER}" \
  --server "${LISTEN}" \
  --replace \
  >/tmp/dodo-client-u1.log 2>&1 &
CPID=$!
cleanup() { kill "${CPID}" "${HPID}" "${SPID}" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 50); do [[ -S "${CONTROL}" ]] && break; sleep 0.05; done

CONTROL="${CONTROL}" python3 - <<'PY'
import json, os, socket

path = os.environ["CONTROL"]

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15)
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

r = req({"op": "connect"})
assert r.get("connected") is True, r
r = req({"op": "put_config_yaml", "yaml": """
mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
  - name: TUNNEL
    type: tunnel
rules:
  - domain: example.com
    outbound: TUNNEL
"""})
assert r.get("op") == "ok", r
r = req({"op": "set_mode", "mode": "rule"})
assert r.get("op") in ("ok", "state"), r
n = req({"op": "get_netcfg"})
routes = n.get("routes") or []
assert "0.0.0.0/1" in routes and "128.0.0.0/1" in routes, routes
assert "198.51.100.99" in routes, routes

# TUNNEL domain A must NOT pave a public /32 (Capture is the split plane).
r = req({
    "op": "notify_dns_answers",
    "domain": "www.example.com",
    "ips": ["1.2.3.4"],
})
assert r.get("op") == "ok", r
n = req({"op": "get_netcfg"})
routes = n.get("routes") or []
assert "1.2.3.4" not in routes, routes
assert "0.0.0.0/1" in routes, routes

ev = req({"op": "eval_rule", "domain": "www.example.com", "ip": "1.2.3.4"})
assert ev.get("outbound") == "TUNNEL", ev

r = req({"op": "set_mode", "mode": "off"})
assert r.get("op") in ("ok", "state"), r
n = req({"op": "get_netcfg"})
routes = n.get("routes") or []
assert "0.0.0.0/1" not in routes and "128.0.0.0/1" not in routes, routes

r = req({"op": "disconnect"})
assert r.get("op") in ("ok", "state"), r
print("u1 classify mock ok")
PY

echo "PASS: verify-u1-classify-mock"
