#!/usr/bin/env bash
# S1–S5 stub acceptance (no sudo, no system DNS/route changes):
#   S1 load_config YAML
#   S2 covered by CI workflow (this script is what CI runs for S1–S5)
#   S3 control surface: set_mode + eval_rule
#   S4 resolve_dns via dodo-dns-stub :15353
#   S5 route_decide / route_probe (DIRECT skip + TUNNEL inject)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CONTROL_SOCK="/tmp/dodo-plus-client-s15-verify.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-s15-verify.sock"
QUIC_ADDR="127.0.0.1:4437"
UDP_ECHO_PORT=12359
FIXTURE="${ROOT}/fixtures/stub-rules.yaml"
DNS_STUB="127.0.0.1:15353"

SERVER_PID=""
HELPER_PID=""
CLIENT_PID=""
STUB_PID=""
ECHO_PID=""
STATE_DIR="$(mktemp -d)"
export DODO_STATE_DIR="${STATE_DIR}"

cleanup() {
  set +e
  set +m
  for pid in "${CLIENT_PID}" "${HELPER_PID}" "${SERVER_PID}" "${STUB_PID}" "${ECHO_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  rm -f "${CONTROL_SOCK}" "${HELPER_SOCK}"
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

echo "==> cargo test (core/bridge)"
cargo test -q -p dodo-core -p dodo-bridge

echo "==> build bins"
cargo build -q -p dodo-server -p dodo-helper -p dodo-client -p dodo-dns-stub

echo "==> DNS stub ${DNS_STUB}"
./target/debug/dodo-dns-stub \
  --listen "${DNS_STUB}" \
  --record example.com=93.184.216.34 \
  --record tunnel.fixture.test=127.0.0.1 \
  --record direct.fixture.test=127.0.0.1 \
  >/tmp/dodo-dns-stub-s15.log 2>&1 &
STUB_PID=$!

echo "==> UDP echo 127.0.0.1:${UDP_ECHO_PORT}"
python3 - <<PY &
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", ${UDP_ECHO_PORT}))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
PY
ECHO_PID=$!

rm -f "${HELPER_SOCK}" "${CONTROL_SOCK}"
./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp --allow-local-egress \
  >/tmp/dodo-server-s15.log 2>&1 &
SERVER_PID=$!
./target/debug/dodo-helper --sock "${HELPER_SOCK}" --mock-tun \
  >/tmp/dodo-helper-s15.log 2>&1 &
HELPER_PID=$!

ready=0
for _ in $(seq 1 40); do
  if ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.1
done
[[ "${ready}" -eq 1 ]] || { echo "server not ready"; cat /tmp/dodo-server-s15.log; exit 1; }

./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  --config "${FIXTURE}" \
  --dns-stub "${DNS_STUB}" \
  >/tmp/dodo-client-s15.log 2>&1 &
CLIENT_PID=$!

export CONTROL_SOCK FIXTURE UDP_ECHO_PORT
python3 - <<'PY'
import json, os, socket, sys, time

CONTROL = os.environ["CONTROL_SOCK"]
FIXTURE = os.environ["FIXTURE"]
PORT = int(os.environ["UDP_ECHO_PORT"])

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

# S1 load_config (reload fixture; also proves runtime load)
res = request({"op": "load_config", "path": FIXTURE})
if res.get("op") != "ok":
    print(f"error: load_config: {res}", file=sys.stderr)
    sys.exit(1)
print("S1 ok: load_config")

# S3 set_mode + eval
request({"op": "set_mode", "mode": "rule"})
ev = request({"op": "eval_rule", "domain": "www.example.com"})
if ev.get("outbound") != "TUNNEL":
    print(f"error: eval_rule: {ev}", file=sys.stderr)
    sys.exit(1)
request({"op": "set_mode", "mode": "off"})
ev = request({"op": "eval_rule", "domain": "www.example.com"})
if ev.get("outbound") != "DIRECT":
    print(f"error: mode off: {ev}", file=sys.stderr)
    sys.exit(1)
request({"op": "set_mode", "mode": "rule"})
print("S3 ok: set_mode + eval_rule")

# S4 resolve_dns
dns = request({"op": "resolve_dns", "name": "tunnel.fixture.test"})
if dns.get("op") != "dns_result" or dns.get("ip") != "127.0.0.1":
    print(f"error: resolve_dns: {dns}", file=sys.stderr)
    sys.exit(1)
print("S4 ok: resolve_dns")

# S5 route_decide DIRECT / TUNNEL / REJECT
d = request({"op": "route_decide", "domain": "direct.fixture.test"})
if d.get("outbound") != "DIRECT" or d.get("ip") != "127.0.0.1":
    print(f"error: route_decide direct: {d}", file=sys.stderr)
    sys.exit(1)
t = request({"op": "route_decide", "domain": "tunnel.fixture.test"})
if t.get("outbound") != "TUNNEL":
    print(f"error: route_decide tunnel: {t}", file=sys.stderr)
    sys.exit(1)
# REJECT domain (no DNS needed for decide if stub NXDOMAIN — ads.foo.bad not in zone)
# route_decide with stub will NXDOMAIN — use eval_rule for REJECT, and route_decide only for zoned names.
r = request({"op": "eval_rule", "domain": "ads.foo.bad"})
if r.get("outbound") != "REJECT":
    print(f"error: reject eval: {r}", file=sys.stderr)
    sys.exit(1)

st = request({"op": "connect"}, timeout=20.0)
if not st.get("connected") or st.get("tun_name") != "mock0":
    print(f"error: connect: {st}", file=sys.stderr)
    sys.exit(1)
print("S3 ok: mock connect")

# DIRECT skips inject
rp = request({
    "op": "route_probe",
    "domain": "direct.fixture.test",
    "port": PORT,
    "payload": "skip-me",
})
if rp.get("outbound") != "DIRECT" or not rp.get("skipped") or rp.get("reply_hex"):
    print(f"error: route_probe DIRECT: {rp}", file=sys.stderr)
    sys.exit(1)

# TUNNEL injects via UDP echo
rp = request({
    "op": "route_probe",
    "domain": "tunnel.fixture.test",
    "port": PORT,
    "payload": "via-tunnel",
})
if rp.get("outbound") != "TUNNEL" or rp.get("skipped") or not rp.get("reply_hex"):
    print(f"error: route_probe TUNNEL: {rp}", file=sys.stderr)
    sys.exit(1)
print("S5 ok: route_decide + route_probe")

print("S1–S5 stub OK")
PY
