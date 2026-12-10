#!/usr/bin/env bash
# Verify LaunchDaemon helper: install → sock connectable → create_tun → App-style client connect.
# Leaves the daemon installed (OpenVPN-like). Pass --uninstall to tear down at end.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

UNINSTALL_AT_END=0
if [[ "${1:-}" == "--uninstall" ]]; then
  UNINSTALL_AT_END=1
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: LaunchDaemon verify is macOS-only" >&2
  exit 1
fi

LABEL="app.dodoplus.helper"
DNS_LABEL="app.dodoplus.dns-stub"
HELPER_SOCK="/var/run/dodo-plus/helper.sock"
CONTROL_SOCK="/tmp/dodo-plus-client-launchdaemon-verify.sock"
QUIC_ADDR="127.0.0.1:4439"
CLIENT_LOG="/tmp/dodo-client-launchdaemon-verify.log"
SERVER_PID=""
CLIENT_PID=""
OWN_SERVER=0

cleanup() {
  set +e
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
  if [[ "${OWN_SERVER}" -eq 1 ]] && [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -f "${CONTROL_SOCK}" 2>/dev/null || true
  if [[ "${UNINSTALL_AT_END}" -eq 1 ]]; then
    ./scripts/uninstall-helper-launchdaemon.sh || true
  fi
}
trap cleanup EXIT

echo "==> install LaunchDaemon"
./scripts/install-helper-launchdaemon.sh

echo "==> assert embed-app-helpers layout (dry)"
# Stage a fake app tree and confirm embed script populates Helpers + plists.
FAKE_APP="${ROOT}/target/dmg/verify-embed-fake.app"
rm -rf "${FAKE_APP}"
mkdir -p "${FAKE_APP}/Contents/MacOS"
# Need release bins from install step (or build).
if [[ ! -x "${ROOT}/target/release/dodo-helper" ]]; then
  cargo build -q --release -p dodo-helper -p dodo-dns-stub -p dodo-client
fi
"${ROOT}/scripts/embed-app-helpers.sh" "${FAKE_APP}" release
test -x "${FAKE_APP}/Contents/Helpers/dodo-helper"
test -x "${FAKE_APP}/Contents/Helpers/dodo-dns-stub"
test -x "${FAKE_APP}/Contents/Helpers/dodo-client"
test -f "${FAKE_APP}/Contents/Resources/LaunchDaemons/app.dodoplus.helper.plist"
test -f "${FAKE_APP}/Contents/Resources/LaunchDaemons/app.dodoplus.dns-stub.plist"
test -f "${FAKE_APP}/Contents/Resources/helpers.bundle.version"
test ! -f "${FAKE_APP}/Contents/Helpers/bundle.version"
echo "ok: embed-app-helpers layout"
rm -rf "${FAKE_APP}"

echo "==> launchctl print system/${LABEL}"
launchctl print "system/${LABEL}" | head -n 20

echo "==> launchctl print system/${DNS_LABEL}"
launchctl print "system/${DNS_LABEL}" | head -n 20

echo "==> dns-stub answering on 127.0.0.1:53"
python3 - <<'PY'
import socket, sys
q = bytes([
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d,
    0x00, 0x00, 0x01, 0x00, 0x01,
])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
try:
    s.sendto(q, ("127.0.0.1", 53))
    data, _ = s.recvfrom(512)
    assert len(data) >= 12, data
    print("ok: dns-stub reply len=", len(data))
except Exception as e:
    print(f"error: dns-stub not answering: {e}", file=sys.stderr)
    sys.exit(1)
finally:
    s.close()
PY

echo "==> helper hello via ${HELPER_SOCK}"
python3 - <<PY
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
s.connect("${HELPER_SOCK}")
s.sendall(b'{"op":"hello","helper":0}\n')
line = s.makefile().readline()
s.close()
obj = json.loads(line)
assert obj.get("op") == "hello_ok", obj
print("hello_ok caps=", obj.get("caps"))
PY

echo "==> cargo build client/server"
cargo build -q -p dodo-server -p dodo-client

echo "==> ensure QUIC server on ${QUIC_ADDR}"
ping_ok() { ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; }
if ping_ok; then
  echo "server already up"
else
  ./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp \
    >"/tmp/dodo-server-launchdaemon-verify.log" 2>&1 &
  SERVER_PID=$!
  OWN_SERVER=1
  ready=0
  for _ in $(seq 1 40); do
    if ping_ok; then ready=1; break; fi
    sleep 0.1
  done
  [[ "${ready}" -eq 1 ]] || { echo "server not ready"; exit 1; }
fi

rm -f "${CONTROL_SOCK}" "${CLIENT_LOG}"
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  --dns-stub 127.0.0.1:15353 \
  --replace \
  >"${CLIENT_LOG}" 2>&1 &
CLIENT_PID=$!

export CONTROL_SOCK CLIENT_LOG HELPER_SOCK LABEL
python3 - <<'PY'
import json, os, re, socket, sys, time

CONTROL = os.environ["CONTROL_SOCK"]
CLIENT_LOG = os.environ["CLIENT_LOG"]

def request(obj, timeout=25.0):
    deadline = time.time() + 20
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

print("==> connect (expect real utun + pump)")
st = request({"op": "connect"}, timeout=30.0)
tun = st.get("tun_name") or ""
if not st.get("connected") or not re.fullmatch(r"utun\d+", tun):
    print(f"error: expected real utun, got {st}", file=sys.stderr)
    print(open(CLIENT_LOG, errors="replace").read()[-3000:], file=sys.stderr)
    sys.exit(1)
print(f"ok: connect tun_name={tun}")

deadline = time.time() + 5
while time.time() < deadline:
    log = open(CLIENT_LOG, errors="replace").read()
    if "TUN pump spawned" in log:
        break
    time.sleep(0.1)
else:
    print("error: missing 'TUN pump spawned' in client log", file=sys.stderr)
    print(open(CLIENT_LOG, errors="replace").read()[-3000:], file=sys.stderr)
    sys.exit(1)
print("ok: TUN pump spawned")

request({"op": "disconnect"}, timeout=10.0)
print("ok: disconnect")
PY

kill "${CLIENT_PID}" 2>/dev/null || true
wait "${CLIENT_PID}" 2>/dev/null || true
CLIENT_PID=""

if ! launchctl print "system/${LABEL}" >/dev/null 2>&1; then
  echo "error: LaunchDaemon helper exited after client quit" >&2
  exit 1
fi
if ! launchctl print "system/${DNS_LABEL}" >/dev/null 2>&1; then
  echo "error: LaunchDaemon dns-stub exited after client quit" >&2
  exit 1
fi
python3 - <<PY
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
s.connect("${HELPER_SOCK}")
s.close()
print("ok: helper sock still connectable after client exit")
PY
python3 - <<'PY'
import socket, sys
q = bytes([
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d,
    0x00, 0x00, 0x01, 0x00, 0x01,
])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
try:
    s.sendto(q, ("127.0.0.1", 53))
    data, _ = s.recvfrom(512)
    assert len(data) >= 12
    print("ok: dns-stub still answering after client exit")
except Exception as e:
    print(f"error: dns-stub died after client exit: {e}", file=sys.stderr)
    sys.exit(1)
finally:
    s.close()
PY

echo "PASS: LaunchDaemon helper + dns-stub verified"
if [[ "${UNINSTALL_AT_END}" -eq 1 ]]; then
  echo "(will uninstall on exit)"
else
  echo "daemons left installed; uninstall with ./scripts/uninstall-helper-launchdaemon.sh"
fi
