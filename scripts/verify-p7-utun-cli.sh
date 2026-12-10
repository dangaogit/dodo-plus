#!/usr/bin/env bash
# P7: real macOS utun via CLI — NO DNS hijack. Uses --no-tun-pump so Capture
# split-default is not installed (a reader-less utun must not steal the default).
# Datapath proven with debug_tcp_probe while holding the tunnel (--no-tun-pump).
#
# Requires: macOS, sudo (for dodo-helper without --mock-tun).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: P7 real utun verify is macOS-only" >&2
  exit 1
fi

if ! sudo -n true 2>/dev/null; then
  echo "P7 needs sudo for real utun (will not change DNS/routes)."
  echo "Run this script in your own terminal so you can enter the password:"
  echo "  cd $ROOT && ./scripts/verify-p7-utun-cli.sh"
  # Still attempt interactive sudo below when a TTY exists.
  if [[ ! -t 0 ]]; then
    echo "error: no TTY for sudo password (agent/CI non-interactive)" >&2
    exit 1
  fi
fi

CONTROL_SOCK="/tmp/dodo-plus-client-p7-verify.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-p7-verify.sock"
QUIC_ADDR="127.0.0.1:4433"
TCP_ECHO_PORT=23456
PAYLOAD="ping-utun"
SERVER_PID=""
HELPER_PID=""
CLIENT_PID=""
LOCAL_ECHO_PID=""
OWN_SERVER=0
COMPOSE_FILE="deploy/docker/docker-compose.yml"

cleanup() {
  if [[ -n "${CLIENT_PID}" ]] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY' 2>/dev/null || true
import json, os, socket
path = os.environ["CONTROL_SOCK"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(path)
    s.sendall(b'{"op":"disconnect"}\n')
    s.recv(4096)
except Exception:
    pass
finally:
    s.close()
PY
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  if [[ -n "${LOCAL_ECHO_PID}" ]] && kill -0 "${LOCAL_ECHO_PID}" 2>/dev/null; then
    kill "${LOCAL_ECHO_PID}" 2>/dev/null || true
    wait "${LOCAL_ECHO_PID}" 2>/dev/null || true
  fi
  if [[ -n "${HELPER_PID}" ]]; then
    sudo kill "${HELPER_PID}" 2>/dev/null || true
    sleep 0.2
  fi
  if [[ "${OWN_SERVER}" -eq 1 ]] && [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  # Sock may briefly be root-owned before reown; always sudo-rm.
  sudo rm -f "${CONTROL_SOCK}" "${HELPER_SOCK}" 2>/dev/null || rm -f "${CONTROL_SOCK}" "${HELPER_SOCK}" || true
}
trap cleanup EXIT

echo "==> cargo build"
cargo build -q -p dodo-server -p dodo-helper -p dodo-client

echo "==> ensure QUIC server on ${QUIC_ADDR}"
if cargo run -q -p dodo-client -- --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
  echo "server already up"
else
  ./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp \
    >/tmp/dodo-server-p7-verify.log 2>&1 &
  SERVER_PID=$!
  OWN_SERVER=1
  ready=0
  for _ in $(seq 1 40); do
    if cargo run -q -p dodo-client -- --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if [[ "${ready}" -ne 1 ]]; then
    echo "error: could not start dodo-server" >&2
    cat /tmp/dodo-server-p7-verify.log >&2 || true
    exit 1
  fi
fi

TCP_DST=""
CID="$(docker compose -f "${COMPOSE_FILE}" ps -q tcp-echo 2>/dev/null || true)"
if [[ -n "${CID}" ]]; then
  TIP="$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CID}" 2>/dev/null || true)"
  TIP="$(printf '%s\n' ${TIP} | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print; exit}')"
  if [[ -n "${TIP}" ]]; then
    TCP_DST="${TIP}:${TCP_ECHO_PORT}"
    echo "using docker tcp-echo ${TCP_DST}"
  fi
fi

if [[ -z "${TCP_DST}" ]]; then
  echo "==> start local TCP echo on 127.0.0.1:23456"
  python3 - <<'PY' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 23456))
s.listen(8)
while True:
    c, _ = s.accept()
    with c:
        while True:
            d = c.recv(65535)
            if not d:
                break
            c.sendall(d)
PY
  LOCAL_ECHO_PID=$!
  TCP_DST="127.0.0.1:23456"
  sleep 0.2
fi

rm -f "${HELPER_SOCK}" "${CONTROL_SOCK}" 2>/dev/null || true
sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true

echo "==> sudo dodo-helper (REAL utun, no mock) on ${HELPER_SOCK}"
echo "    (password prompt if needed; does NOT touch DNS/routes)"
echo "    sock will be re-owned to \$SUDO_UID so unprivileged client can connect"
sudo ./target/debug/dodo-helper --sock "${HELPER_SOCK}" \
  >/tmp/dodo-helper-p7-verify.log 2>&1 &
HELPER_PID=$!

for _ in $(seq 1 50); do
  if [[ -S "${HELPER_SOCK}" ]]; then
    # Wait until we (non-root) can connect — reown may race briefly.
    if python3 -c "import socket;s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(0.2);s.connect('${HELPER_SOCK}');s.close()" 2>/dev/null; then
      break
    fi
  fi
  if ! kill -0 "${HELPER_PID}" 2>/dev/null; then
    echo "error: dodo-helper exited; log:" >&2
    cat /tmp/dodo-helper-p7-verify.log >&2 || true
    exit 1
  fi
  sleep 0.1
done
if [[ ! -S "${HELPER_SOCK}" ]]; then
  echo "error: helper sock not ready" >&2
  exit 1
fi
if ! python3 -c "import socket;s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(1);s.connect('${HELPER_SOCK}');s.close()" 2>/dev/null; then
  echo "error: cannot connect to helper sock as current user (reown failed?)" >&2
  ls -la "${HELPER_SOCK}" >&2 || true
  cat /tmp/dodo-helper-p7-verify.log >&2 || true
  exit 1
fi

echo "==> dodo-client --no-tun-pump (NO --apply-netcfg)"
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  --no-tun-pump \
  >/tmp/dodo-client-p7-verify.log 2>&1 &
CLIENT_PID=$!

export CONTROL_SOCK TCP_DST PAYLOAD
python3 - <<'PY'
import json, os, re, socket, sys, time

CONTROL = os.environ["CONTROL_SOCK"]
TCP_DST = os.environ["TCP_DST"]
PAYLOAD = os.environ["PAYLOAD"]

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

st = request({"op": "connect"}, timeout=20.0)
tun = st.get("tun_name") or ""
if not st.get("connected"):
    print(f"error: connect failed: {st}", file=sys.stderr)
    sys.exit(1)
if not re.fullmatch(r"utun\d+", tun):
    print(f"error: expected real utunN, got tun_name={tun!r} state={st}", file=sys.stderr)
    sys.exit(1)
print(f"connect OK tun_name={tun}")

cfg = request({"op": "get_netcfg"})
if cfg.get("op") != "netcfg":
    print(f"error: get_netcfg: {cfg}", file=sys.stderr)
    sys.exit(1)
dns = cfg.get("dns") or {}
routes = cfg.get("routes") or []
if dns:
    print(f"error: dns should be empty without --apply-netcfg: {cfg}", file=sys.stderr)
    sys.exit(1)
if routes:
    print(f"error: routes should be empty with --no-tun-pump (no Capture): {cfg}", file=sys.stderr)
    sys.exit(1)
print(f"netcfg OK (empty dns/routes; mock={cfg.get('mock')})")

probe = request(
    {"op": "debug_tcp_probe", "dst": TCP_DST, "payload": PAYLOAD},
    timeout=20.0,
)
if probe.get("op") != "injected" or "reply_hex" not in probe:
    print(f"error: debug_tcp_probe failed: {probe}", file=sys.stderr)
    sys.exit(1)
want = PAYLOAD.encode().hex()
if want not in probe["reply_hex"]:
    print(f"error: payload not in reply: {probe}", file=sys.stderr)
    sys.exit(1)
print(f"debug_tcp_probe OK dst={TCP_DST}")

disc = request({"op": "disconnect"})
if disc.get("connected"):
    print(f"error: disconnect failed: {disc}", file=sys.stderr)
    sys.exit(1)
print("disconnect OK")
print("P7 real utun CLI verify OK")
PY

echo "P7 utun CLI verify OK (no DNS/route changes)"
