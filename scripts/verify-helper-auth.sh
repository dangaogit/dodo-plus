#!/usr/bin/env bash
# #4 Helper peercred + per-op caps hard-check.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test -q -p dodo-helper peercred
cargo test -q -p dodo-bridge helper
cargo build -q -p dodo-helper

SOCK_DENY=/tmp/dodo-plus-helper-auth-deny.sock
SOCK_CAPS=/tmp/dodo-plus-helper-auth-caps.sock
rm -f "${SOCK_DENY}" "${SOCK_CAPS}"

# --- UID deny: allowlist only uid 0; current user must be rejected at accept ---
DODO_HELPER_ALLOW_UIDS=0 ./target/debug/dodo-helper \
  --sock "${SOCK_DENY}" --mock-tun --replace \
  >/tmp/dodo-helper-auth-deny.log 2>&1 &
DPID=$!
cleanup() {
  kill "${DPID}" "${CPID:-}" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 40); do [[ -S "${SOCK_DENY}" ]] && break; sleep 0.05; done

SOCK_DENY="${SOCK_DENY}" python3 - <<'PY'
import json, os, socket, sys
path = os.environ["SOCK_DENY"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
s.connect(path)
s.sendall(b'{"op":"ping"}\n')
try:
    data = s.recv(4096)
except socket.timeout:
    data = b""
s.close()
# Rejected peers: connection dropped with no JSON (or empty).
if data.strip():
    try:
        obj = json.loads(data.split(b"\n", 1)[0])
    except Exception:
        obj = None
    if obj and obj.get("op") == "pong":
        print("error: expected UID deny, got pong", file=sys.stderr)
        sys.exit(1)
print("uid deny ok")
PY
kill "${DPID}" 2>/dev/null || true
wait "${DPID}" 2>/dev/null || true
DPID=""

# --- Cap deny: ping+hello only; create_tun → cap_denied ---
DODO_HELPER_CAPS=ping ./target/debug/dodo-helper \
  --sock "${SOCK_CAPS}" --mock-tun --replace \
  >/tmp/dodo-helper-auth-caps.log 2>&1 &
CPID=$!
for _ in $(seq 1 40); do [[ -S "${SOCK_CAPS}" ]] && break; sleep 0.05; done

SOCK_CAPS="${SOCK_CAPS}" python3 - <<'PY'
import json, os, socket, sys
path = os.environ["SOCK_CAPS"]

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3)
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

r = req({"op": "hello", "helper": 0})
assert r.get("op") == "hello_ok", r
assert r.get("caps") == ["ping"], r
r = req({"op": "ping"})
assert r.get("op") == "pong", r
r = req({"op": "create_tun"})
assert r.get("op") == "error" and r.get("code") == "cap_denied", r
print("cap deny ok")
PY

echo "PASS: verify-helper-auth (#4)"
