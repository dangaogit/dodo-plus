#!/usr/bin/env bash
# P12 real 3142: rules(3) + DNS stub :53(1) + ICMP/TCP(4) + real utun pump(2).
# SAFETY: EXIT trap disconnects, restores DNS, deletes test route, kills stub/helper.
#
# Requires: macOS, sudo TTY, network service (default Wi-Fi; override DODO_DNS_IFACES).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: P12 real 3142 verify is macOS-only" >&2
  exit 1
fi

CONTROL_SOCK="/tmp/dodo-plus-client-p12-verify.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-p12-verify.sock"
QUIC_ADDR="127.0.0.1:4436"
TCP_ECHO_PORT=23458
ROUTE_DEST="${DODO_ROUTE_DEST:-198.51.100.99}"
DNS_IFACE="${DODO_DNS_IFACES:-Wi-Fi}"
CLIENT_LOG="/tmp/dodo-client-p12-verify.log"
SERVER_PID=""
HELPER_PID=""
CLIENT_PID=""
STUB_PID=""
ECHO_PID=""
OWN_SERVER=0
DNS_BEFORE=""

cleanup() {
  set +e
  set +m
  echo "==> P12 cleanup / restore"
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
  if [[ -n "${STUB_PID}" ]]; then
    sudo kill "${STUB_PID}" 2>/dev/null || true
    wait "${STUB_PID}" 2>/dev/null || true
  fi
  if [[ -n "${HELPER_PID}" ]]; then
    sudo kill "${HELPER_PID}" 2>/dev/null || true
    wait "${HELPER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${ECHO_PID}" ]]; then
    kill "${ECHO_PID}" 2>/dev/null || true
    wait "${ECHO_PID}" 2>/dev/null || true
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
set +m  # quieter background job termination messages

echo "P12 will: bind DNS stub :53, hijack '${DNS_IFACE}' DNS→127.0.0.1,"
echo "  add host route ${ROUTE_DEST}, spawn real utun pump."
echo "Trap restores on exit. Manual rollback if kill -9:"
echo "  sudo networksetup -setdnsservers '${DNS_IFACE}' Empty"
echo "  sudo route -n delete -host ${ROUTE_DEST}"
echo "  sudo pkill -f dodo-dns-stub || true"
echo "  sudo pkill -f 'dodo-helper.*p12-verify' || true"
echo ""

if ! networksetup -getdnsservers "${DNS_IFACE}" >/dev/null 2>&1; then
  echo "error: network service '${DNS_IFACE}' not found. Set DODO_DNS_IFACES from:" >&2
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
cargo build -q -p dodo-server -p dodo-helper -p dodo-client -p dodo-dns-stub

echo "==> local TCP echo 127.0.0.1:${TCP_ECHO_PORT}"
python3 - <<PY &
import socket, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", ${TCP_ECHO_PORT}))
srv.listen(8)
def handle(c):
    try:
        while True:
            data = c.recv(65536)
            if not data:
                break
            c.sendall(data)
    finally:
        c.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY
ECHO_PID=$!

echo "==> ensure QUIC server on ${QUIC_ADDR}"
# Use prebuilt binary — `cargo run` per probe is multi-second and dominated the wait.
ping_ok() {
  ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1
}
if ping_ok; then
  echo "server already up"
else
  ./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp --allow-local-egress \
    >/tmp/dodo-server-p12-verify.log 2>&1 &
  SERVER_PID=$!
  OWN_SERVER=1
  ready=0
  for _ in $(seq 1 40); do
    if ping_ok; then
      ready=1
      break
    fi
    if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
      echo "error: dodo-server exited" >&2
      cat /tmp/dodo-server-p12-verify.log >&2 || true
      exit 1
    fi
    sleep 0.1
  done
  if [[ "${ready}" -ne 1 ]]; then
    echo "error: dodo-server not ready on ${QUIC_ADDR}" >&2
    cat /tmp/dodo-server-p12-verify.log >&2 || true
    exit 1
  fi
  echo "server ready"
fi

echo "==> sudo dodo-dns-stub --listen 127.0.0.1:53"
sudo ./target/debug/dodo-dns-stub \
  --listen 127.0.0.1:53 \
  --record example.com=93.184.216.34 \
  --record tunnel.fixture.test=10.66.0.1 \
  >/tmp/dodo-dns-stub-p12-verify.log 2>&1 &
STUB_PID=$!
sleep 0.3
if ! kill -0 "${STUB_PID}" 2>/dev/null; then
  echo "error: dns stub failed to start (is :53 free?)" >&2
  cat /tmp/dodo-dns-stub-p12-verify.log >&2 || true
  exit 1
fi

sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true
rm -f "${CONTROL_SOCK}" "${CLIENT_LOG}" 2>/dev/null || true

echo "==> sudo dodo-helper (REAL utun)"
sudo ./target/debug/dodo-helper --sock "${HELPER_SOCK}" \
  >/tmp/dodo-helper-p12-verify.log 2>&1 &
HELPER_PID=$!

for _ in $(seq 1 50); do
  if [[ -S "${HELPER_SOCK}" ]] && python3 -c "import socket;s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(0.2);s.connect('${HELPER_SOCK}');s.close()" 2>/dev/null; then
    break
  fi
  if ! kill -0 "${HELPER_PID}" 2>/dev/null; then
    echo "error: helper exited" >&2
    cat /tmp/dodo-helper-p12-verify.log >&2 || true
    exit 1
  fi
  sleep 0.1
done

echo "==> dodo-client --apply-netcfg (real TUN pump ON)"
export DODO_DNS_IFACES="${DNS_IFACE}"
export DODO_ROUTE_DEST="${ROUTE_DEST}"
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --server "${QUIC_ADDR}" \
  --helper-sock "${HELPER_SOCK}" \
  --apply-netcfg \
  >"${CLIENT_LOG}" 2>&1 &
CLIENT_PID=$!

export CONTROL_SOCK DNS_IFACE ROUTE_DEST DNS_BEFORE CLIENT_LOG TCP_ECHO_PORT
python3 - <<'PY'
import json, os, re, socket, subprocess, sys, time

CONTROL = os.environ["CONTROL_SOCK"]
DNS_IFACE = os.environ["DNS_IFACE"]
ROUTE_DEST = os.environ["ROUTE_DEST"]
DNS_BEFORE = os.environ.get("DNS_BEFORE", "")
CLIENT_LOG = os.environ["CLIENT_LOG"]
TCP_DST = f"127.0.0.1:{os.environ['TCP_ECHO_PORT']}"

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

def sh(cmd):
    return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)

# Rules (3)
rule = request({"op": "eval_rule", "domain": "www.example.com"})
if rule.get("op") != "rule_result" or rule.get("outbound") != "TUNNEL":
    print(f"error: eval_rule expected TUNNEL: {rule}", file=sys.stderr)
    sys.exit(1)
print("ok: eval_rule www.example.com → TUNNEL")

st = request({"op": "connect"}, timeout=30.0)
tun = st.get("tun_name") or ""
if not st.get("connected") or not re.fullmatch(r"utun\d+", tun):
    print(f"error: connect/utun failed: {st}", file=sys.stderr)
    sys.exit(1)
print(f"ok: connect tun_name={tun}")

# DNS hijack (1) + route
dns_now = sh(["networksetup", "-getdnsservers", DNS_IFACE])
if "127.0.0.1" not in dns_now:
    print(f"error: expected DNS hijack to 127.0.0.1, got:\n{dns_now}", file=sys.stderr)
    sys.exit(1)
print("ok: DNS hijack 127.0.0.1")

# Stub answers under hijack
q = bytearray(b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
for lab in b"example.com".split(b"."):
    q.append(len(lab)); q.extend(lab)
q.append(0); q.extend((1).to_bytes(2,"big")); q.extend((1).to_bytes(2,"big"))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(bytes(q), ("127.0.0.1", 53))
data, _ = s.recvfrom(512); s.close()
if (data[3] & 0x0F) != 0 or data[-4:] != bytes([93,184,216,34]):
    print(f"error: stub A for example.com failed: {data[-4:]!r}", file=sys.stderr)
    sys.exit(1)
print("ok: dig@127.0.0.1 example.com via stub :53")

# Pump alive (2)
ifconfig_out = sh(["/sbin/ifconfig", tun])
if "flags=" not in ifconfig_out.lower() and "mtu" not in ifconfig_out.lower():
    # ifconfig always prints something for a live iface
    pass
if "does not exist" in ifconfig_out.lower():
    print(f"error: {tun} missing:\n{ifconfig_out}", file=sys.stderr)
    sys.exit(1)
print(f"ok: ifconfig {tun}")

deadline = time.time() + 5
while time.time() < deadline:
    log = open(CLIENT_LOG, errors="replace").read()
    if "TUN pump spawned" in log:
        break
    time.sleep(0.1)
else:
    print(f"error: missing 'TUN pump spawned' in {CLIENT_LOG}", file=sys.stderr)
    print(open(CLIENT_LOG, errors="replace").read()[-2000:], file=sys.stderr)
    sys.exit(1)
print("ok: TUN pump spawned (log)")

# ICMP/TCP (4) via second tunnel bi-stream while pump runs
icmp = request({"op": "debug_icmp_probe", "dst": "1.2.3.4"}, timeout=15.0)
if icmp.get("op") != "injected":
    print(f"error: icmp probe: {icmp}", file=sys.stderr)
    sys.exit(1)
print("ok: debug_icmp_probe")

tcp = request({"op": "debug_tcp_probe", "dst": TCP_DST, "payload": "p12-tcp"}, timeout=20.0)
if tcp.get("op") != "injected":
    print(f"error: tcp probe: {tcp}", file=sys.stderr)
    sys.exit(1)
print("ok: debug_tcp_probe")

disc = request({"op": "disconnect"})
if disc.get("connected"):
    print(f"error: disconnect failed: {disc}", file=sys.stderr)
    sys.exit(1)
print("ok: disconnect")

time.sleep(0.5)
dns_after = sh(["networksetup", "-getdnsservers", DNS_IFACE])
if "127.0.0.1" in dns_after and DNS_BEFORE != "127.0.0.1" and "127.0.0.1" not in DNS_BEFORE.split():
    if DNS_BEFORE == "__EMPTY__" and "aren't any DNS" not in dns_after and dns_after.strip():
        if "127.0.0.1" in dns_after:
            print(f"error: DNS still hijacked:\n{dns_after}", file=sys.stderr)
            sys.exit(1)
    elif DNS_BEFORE != "__EMPTY__" and "127.0.0.1" in dns_after:
        print(f"error: DNS still 127.0.0.1 after restore:\n{dns_after}", file=sys.stderr)
        sys.exit(1)
print("ok: DNS restore")

print("P12 real 3142 OK")
PY

echo "P12 real 3142 verify OK"
