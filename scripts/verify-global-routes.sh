#!/usr/bin/env bash
# #10 global split-default routes (mock helper, no sudo).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test -q -p dodo-helper netcfg::tests::mock_global
cargo build -q -p dodo-helper -p dodo-client -p dodo-server

HELPER=/tmp/dodo-plus-helper-global.sock
CONTROL=/tmp/dodo-plus-client-global.sock
LISTEN=127.0.0.1:4466
rm -f "${HELPER}" "${CONTROL}"

./target/debug/dodo-server --listen "${LISTEN}" >/tmp/dodo-server-global.log 2>&1 &
SPID=$!
./target/debug/dodo-helper --sock "${HELPER}" --mock-tun --replace \
  >/tmp/dodo-helper-global.log 2>&1 &
HPID=$!
DODO_ROUTE_DEST=198.51.100.99 DODO_ROUTE_GATEWAY=10.0.0.1 \
./target/debug/dodo-client \
  --control-sock "${CONTROL}" \
  --helper-sock "${HELPER}" \
  --server "${LISTEN}" \
  --replace \
  >/tmp/dodo-client-global.log 2>&1 &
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
        buf += s.recv(65536)
    s.close()
    return json.loads(buf.split(b"\n", 1)[0])

r = req({"op": "connect"})
assert r.get("connected") is True, r
# Default mode is rule: Capture is on for rule and global.
n = req({"op": "get_netcfg"})
routes = n.get("routes") or []
assert "0.0.0.0/1" in routes and "128.0.0.0/1" in routes, routes
assert "198.51.100.99" in routes, routes
assert "bypass:192.168.0.0/16" in routes, routes
assert "bypass:169.254.0.0/16" in routes, routes
assert not any(r == "192.168.0.0/16" for r in routes), routes
r = req({"op": "set_mode", "mode": "global"})
assert r.get("op") in ("ok", "state"), r
n = req({"op": "get_netcfg"})
routes = n.get("routes") or []
assert "0.0.0.0/1" in routes and "128.0.0.0/1" in routes, routes
r = req({"op": "set_mode", "mode": "rule"})
assert r.get("op") in ("ok", "state"), r
n = req({"op": "get_netcfg"})
routes = n.get("routes") or []
assert "0.0.0.0/1" in routes and "128.0.0.0/1" in routes, routes
r = req({"op": "set_mode", "mode": "off"})
assert r.get("op") in ("ok", "state"), r
n = req({"op": "get_netcfg"})
routes = n.get("routes") or []
assert "0.0.0.0/1" not in routes and "128.0.0.0/1" not in routes, routes
assert not any(r.startswith("bypass:") or r.startswith("tun-cidr:") for r in routes), routes
print("global routes ok")
PY

echo "PASS: verify-global-routes (#10)"
