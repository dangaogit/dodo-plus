#!/usr/bin/env bash
# App real-path acceptance (CLI mirror of App defaults):
#   real helper (no --mock-tun), client WITHOUT --apply-netcfg, WITH TUN pump
#   (no --no-tun-pump). Asserts utun* + "TUN pump spawned" + optional icmp/tcp probe.
#
# Requires: macOS + sudo TTY. Does NOT hijack system DNS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: App real-path verify is macOS-only" >&2
  exit 1
fi

CONTROL_SOCK="/tmp/dodo-plus-client-app-real.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-app-real.sock"
QUIC_ADDR="127.0.0.1:4438"
CLIENT_LOG="/tmp/dodo-client-app-real.log"
SERVER_PID=""
HELPER_PID=""
CLIENT_PID=""
OWN_SERVER=0

cleanup() {
  set +e
  set +m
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
  if [[ -n "${HELPER_PID}" ]]; then
    sudo kill "${HELPER_PID}" 2>/dev/null || true
    wait "${HELPER_PID}" 2>/dev/null || true
  fi
  if [[ "${OWN_SERVER}" -eq 1 ]] && [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true
  rm -f "${CONTROL_SOCK}" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> cargo build"
cargo build -q -p dodo-server -p dodo-helper -p dodo-client

echo "==> ensure QUIC server on ${QUIC_ADDR}"
ping_ok() { ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; }
if ping_ok; then
  echo "server already up"
else
  ./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp \
    >/tmp/dodo-server-app-real.log 2>&1 &
  SERVER_PID=$!
  OWN_SERVER=1
  ready=0
  for _ in $(seq 1 40); do
    if ping_ok; then ready=1; break; fi
    sleep 0.1
  done
  [[ "${ready}" -eq 1 ]] || { echo "server not ready"; exit 1; }
fi

sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true
rm -f "${CONTROL_SOCK}" "${CLIENT_LOG}" 2>/dev/null || true

echo "==> sudo dodo-helper (REAL utun, App default)"
sudo ./target/debug/dodo-helper --sock "${HELPER_SOCK}" \
  >/tmp/dodo-helper-app-real.log 2>&1 &
HELPER_PID=$!

for _ in $(seq 1 50); do
  if [[ -S "${HELPER_SOCK}" ]]; then break; fi
  if ! kill -0 "${HELPER_PID}" 2>/dev/null; then
    echo "error: helper exited" >&2
    cat /tmp/dodo-helper-app-real.log >&2 || true
    exit 1
  fi
  sleep 0.1
done

echo "==> dodo-client App-real flags (no --apply-netcfg, pump ON)"
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  --dns-stub 127.0.0.1:15353 \
  >"${CLIENT_LOG}" 2>&1 &
CLIENT_PID=$!

export CONTROL_SOCK CLIENT_LOG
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

# Second bi-stream still serves probes while pump runs.
icmp = request({"op": "debug_icmp_probe", "dst": "1.2.3.4"}, timeout=15.0)
if icmp.get("op") != "injected":
    print(f"error: icmp probe: {icmp}", file=sys.stderr)
    sys.exit(1)
print("ok: debug_icmp_probe (probe stream + pump)")

cfg = request({"op": "get_netcfg"})
if cfg.get("mock") is not False:
    print(f"error: expected real helper mock=false: {cfg}", file=sys.stderr)
    sys.exit(1)
# No --apply-netcfg → empty bookkeeping
dns = cfg.get("dns") or {}
routes = cfg.get("routes") or []
if dns or routes:
    print(f"warn: expected empty netcfg without apply-netcfg, got {cfg}")
else:
    print("ok: netcfg empty (no apply-netcfg)")

disc = request({"op": "disconnect"})
if disc.get("connected"):
    print(f"error: disconnect: {disc}", file=sys.stderr)
    sys.exit(1)
print("ok: disconnect")
print("App real-path OK")
PY

echo "App real-path verify OK"
