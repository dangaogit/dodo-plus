#!/usr/bin/env bash
# Live acceptance: global mode must install real split-default via utun AND stay up >35s.
# Requires: running App/client control sock + privileged helper (not --mock-tun).
set -euo pipefail
CONTROL="${DODO_CONTROL_SOCK:-/tmp/dodo-plus-client.sock}"
[[ -S "${CONTROL}" ]] || { echo "missing control sock ${CONTROL}" >&2; exit 1; }

CONTROL="${CONTROL}" python3 - <<'PY'
import json, os, socket, subprocess, time

path = os.environ["CONTROL"]

def req(obj, timeout=20):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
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

st = req({"op": "get_status"})
if not st.get("connected"):
    r = req({"op": "connect"})
    assert r.get("connected") is True, r

r = req({"op": "set_mode", "mode": "global"})
assert r.get("op") in ("ok", "state"), r

st = req({"op": "get_status"})
tun = st.get("tun_name")
assert tun and str(tun).startswith("utun"), st

ifc = subprocess.check_output(["ifconfig", tun], text=True)
assert "inet " in ifc, f"tun has no ipv4:\n{ifc}"

rg = subprocess.check_output(["route", "-n", "get", "8.8.8.8"], text=True)
assert f"interface: {tun}" in rg or tun in rg, f"8.8.8.8 not via {tun}:\n{rg}"

t0 = time.time()
for i in range(36):
    time.sleep(1)
    st = req({"op": "get_status"})
    if not st.get("connected"):
        raise SystemExit(f"DROPPED after {time.time()-t0:.1f}s (want >35s keep-alive)")
print("global live routes + keepalive ok", f"tun={tun}", f"uptime>={int(time.time()-t0)}s")
PY

echo "PASS: verify-global-live-routes"
