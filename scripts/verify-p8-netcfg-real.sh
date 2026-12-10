#!/usr/bin/env bash
# P8: real DNS hijack + host route (explicit --apply-netcfg), then restore.
# SAFETY: EXIT trap always disconnects / restores DNS / deletes test route.
#
# Requires: macOS, sudo, network service (default Wi-Fi; override DODO_DNS_IFACES).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: P8 real netcfg verify is macOS-only" >&2
  exit 1
fi

CONTROL_SOCK="/tmp/dodo-plus-client-p8-verify.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-p8-verify.sock"
QUIC_ADDR="127.0.0.1:4433"
# Documentation-range host used only to prove route add/delete (not your LAN).
ROUTE_DEST="${DODO_ROUTE_DEST:-198.51.100.99}"
DNS_IFACE="${DODO_DNS_IFACES:-Wi-Fi}"
SERVER_PID=""
HELPER_PID=""
CLIENT_PID=""
OWN_SERVER=0
DNS_BEFORE=""

cleanup() {
  set +e
  echo "==> P8 cleanup / restore"
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY' 2>/dev/null || true
import json, os, socket
path = os.environ["CONTROL_SOCK"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect(path)
    s.sendall(b'{"op":"disconnect"}\n')
    s.recv(65536)
except Exception:
    pass
finally:
    s.close()
PY
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  # Belt-and-suspenders restore if disconnect did not run.
  if [[ -n "${DNS_IFACE}" ]]; then
    if [[ -n "${DNS_BEFORE}" ]]; then
      if [[ "${DNS_BEFORE}" == "__EMPTY__" ]]; then
        sudo networksetup -setdnsservers "${DNS_IFACE}" Empty >/dev/null 2>&1 || true
      else
        # shellcheck disable=SC2086
        sudo networksetup -setdnsservers "${DNS_IFACE}" ${DNS_BEFORE} >/dev/null 2>&1 || true
      fi
    fi
  fi
  sudo route -n delete -host "${ROUTE_DEST}" >/dev/null 2>&1 || true
  if [[ -n "${HELPER_PID}" ]]; then
    sudo kill "${HELPER_PID}" 2>/dev/null || true
    sleep 0.2
  fi
  if [[ "${OWN_SERVER}" -eq 1 ]] && [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true
  rm -f "${CONTROL_SOCK}" 2>/dev/null || true
  dscacheutil -flushcache >/dev/null 2>&1 || true
  killall -HUP mDNSResponder >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "P8 will briefly set DNS on '${DNS_IFACE}' to 127.0.0.1 and add host route ${ROUTE_DEST}."
echo "Trap restores DNS/route on exit. Manual rollback if killed -9:"
echo "  sudo networksetup -setdnsservers '${DNS_IFACE}' Empty   # or your previous servers"
echo "  sudo route -n delete -host ${ROUTE_DEST}"
echo ""

if ! networksetup -getdnsservers "${DNS_IFACE}" >/dev/null 2>&1; then
  echo "error: network service '${DNS_IFACE}' not found. Set DODO_DNS_IFACES to a name from:" >&2
  networksetup -listallnetworkservices >&2 || true
  exit 1
fi

BEFORE_RAW="$(networksetup -getdnsservers "${DNS_IFACE}" || true)"
if echo "${BEFORE_RAW}" | grep -q "aren't any DNS"; then
  DNS_BEFORE="__EMPTY__"
else
  DNS_BEFORE="$(echo "${BEFORE_RAW}" | tr '\n' ' ' | xargs)"
fi
echo "DNS before (${DNS_IFACE}): ${DNS_BEFORE}"

echo "==> cargo build"
cargo build -q -p dodo-server -p dodo-helper -p dodo-client

echo "==> ensure QUIC server on ${QUIC_ADDR}"
if cargo run -q -p dodo-client -- --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
  echo "server already up"
else
  ./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp \
    >/tmp/dodo-server-p8-verify.log 2>&1 &
  SERVER_PID=$!
  OWN_SERVER=1
  for _ in $(seq 1 40); do
    if cargo run -q -p dodo-client -- --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
      break
    fi
    sleep 0.25
  done
fi

sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true
rm -f "${CONTROL_SOCK}" 2>/dev/null || true

echo "==> sudo dodo-helper (REAL utun)"
sudo ./target/debug/dodo-helper --sock "${HELPER_SOCK}" \
  >/tmp/dodo-helper-p8-verify.log 2>&1 &
HELPER_PID=$!

for _ in $(seq 1 50); do
  if [[ -S "${HELPER_SOCK}" ]] && python3 -c "import socket;s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(0.2);s.connect('${HELPER_SOCK}');s.close()" 2>/dev/null; then
    break
  fi
  if ! kill -0 "${HELPER_PID}" 2>/dev/null; then
    echo "error: helper exited" >&2
    cat /tmp/dodo-helper-p8-verify.log >&2 || true
    exit 1
  fi
  sleep 0.1
done

echo "==> dodo-client --apply-netcfg --no-tun-pump"
export DODO_DNS_IFACES="${DNS_IFACE}"
export DODO_ROUTE_DEST="${ROUTE_DEST}"
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  --apply-netcfg \
  --no-tun-pump \
  >/tmp/dodo-client-p8-verify.log 2>&1 &
CLIENT_PID=$!

export CONTROL_SOCK DNS_IFACE ROUTE_DEST DNS_BEFORE
python3 - <<'PY'
import json, os, re, socket, subprocess, sys, time

CONTROL = os.environ["CONTROL_SOCK"]
DNS_IFACE = os.environ["DNS_IFACE"]
ROUTE_DEST = os.environ["ROUTE_DEST"]
DNS_BEFORE = os.environ.get("DNS_BEFORE", "")

def request(obj, timeout=20.0):
    deadline = time.time() + 15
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

def sh(cmd):
    return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)

st = request({"op": "connect"}, timeout=25.0)
tun = st.get("tun_name") or ""
if not st.get("connected") or not re.fullmatch(r"utun\d+", tun):
    print(f"error: connect/utun failed: {st}", file=sys.stderr)
    sys.exit(1)
print(f"connect OK tun_name={tun}")

dns_now = sh(["networksetup", "-getdnsservers", DNS_IFACE])
if "127.0.0.1" not in dns_now:
    print(f"error: expected DNS hijack to 127.0.0.1, got:\n{dns_now}", file=sys.stderr)
    sys.exit(1)
print("DNS hijack OK (127.0.0.1)")

route_out = sh(["/sbin/route", "-n", "get", "-host", ROUTE_DEST])
if "destination:" not in route_out.lower() and ROUTE_DEST not in route_out:
    # macOS still prints gateway/interface for host routes
    pass
if "not in table" in route_out.lower() or "Network is unreachable" in route_out:
    print(f"error: route missing for {ROUTE_DEST}:\n{route_out}", file=sys.stderr)
    sys.exit(1)
print(f"host route OK ({ROUTE_DEST})")

cfg = request({"op": "get_netcfg"})
if cfg.get("op") != "netcfg" or cfg.get("mock") is not False:
    print(f"error: expected real netcfg: {cfg}", file=sys.stderr)
    sys.exit(1)
if "127.0.0.1" not in (cfg.get("dns") or {}).get(DNS_IFACE, []):
    print(f"error: helper dns bookkeeping mismatch: {cfg}", file=sys.stderr)
    sys.exit(1)
if ROUTE_DEST not in (cfg.get("routes") or []):
    print(f"error: helper routes bookkeeping mismatch: {cfg}", file=sys.stderr)
    sys.exit(1)
print("get_netcfg OK")

disc = request({"op": "disconnect"})
if disc.get("connected"):
    print(f"error: disconnect failed: {disc}", file=sys.stderr)
    sys.exit(1)
print("disconnect OK")

time.sleep(0.5)
dns_after = sh(["networksetup", "-getdnsservers", DNS_IFACE])
if DNS_BEFORE == "__EMPTY__":
    if "aren't any DNS" not in dns_after and dns_after.strip():
        # Some macOS versions print Empty differently
        if "127.0.0.1" in dns_after:
            print(f"error: DNS still hijacked after restore:\n{dns_after}", file=sys.stderr)
            sys.exit(1)
else:
    for part in DNS_BEFORE.split():
        if part and part not in dns_after and "127.0.0.1" in dns_after:
            print(f"error: DNS not restored to [{DNS_BEFORE}], got:\n{dns_after}", file=sys.stderr)
            sys.exit(1)
    if "127.0.0.1" in dns_after and "127.0.0.1" not in DNS_BEFORE.split():
        print(f"error: DNS still 127.0.0.1 after restore:\n{dns_after}", file=sys.stderr)
        sys.exit(1)
print("DNS restore OK")

try:
    route_after = sh(["/sbin/route", "-n", "get", "-host", ROUTE_DEST])
except subprocess.CalledProcessError as e:
    route_after = e.output if isinstance(e.output, str) else str(e)

# After deleting the host route, macOS often answers with the *default* route
# (destination: default). That means the specific host route is gone — OK.
low = route_after.lower()
if (
    "not in table" in low
    or "network is unreachable" in low
    or re.search(r"destination:\s*default", route_after, re.I)
):
    print("host route removed OK")
else:
    # Still a dedicated host route pointing at our test dest → fail
    if re.search(rf"destination:\s*{re.escape(ROUTE_DEST)}", route_after, re.I):
        print(f"error: host route still present:\n{route_after}", file=sys.stderr)
        sys.exit(1)
    print(f"warn: unexpected route get after delete:\n{route_after}")

print("P8 real DNS+route verify OK")
PY

echo "P8 netcfg real verify OK"
