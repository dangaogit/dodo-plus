#!/usr/bin/env bash
# Product one-click VPN (macOS): real helper + DNS stub :53 + apply-netcfg + Connect.
# EXIT trap always disconnects and restores DNS / test route.
#
# Usage:
#   ./scripts/one-click-vpn.sh              # bring up, wait for Enter, tear down
#   ./scripts/one-click-vpn.sh --verify     # connect, assert, disconnect (no prompt)
#
# Env:
#   DODO_DNS_IFACES   network service (default Wi-Fi)
#   DODO_SERVER       QUIC addr (default 127.0.0.1:4439)
#   DODO_ROUTE_DEST   host route for netcfg bookkeeping (default 198.51.100.99)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: one-click VPN is macOS-only" >&2
  exit 1
fi

VERIFY=0
if [[ "${1:-}" == "--verify" ]]; then
  VERIFY=1
fi

CONTROL_SOCK="/tmp/dodo-plus-client-oneclick.sock"
HELPER_SOCK="/tmp/dodo-plus-helper-oneclick.sock"
QUIC_ADDR="${DODO_SERVER:-127.0.0.1:4439}"
DNS_IFACE="${DODO_DNS_IFACES:-Wi-Fi}"
ROUTE_DEST="${DODO_ROUTE_DEST:-198.51.100.99}"
CLIENT_LOG="/tmp/dodo-client-oneclick.log"
SERVER_PID=""
HELPER_PID=""
CLIENT_PID=""
STUB_PID=""
OWN_SERVER=0
DNS_BEFORE=""

cleanup() {
  set +e
  set +m
  echo "==> one-click cleanup / restore"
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
  if [[ -n "${DNS_IFACE}" && -n "${DNS_BEFORE}" ]]; then
    if [[ "${DNS_BEFORE}" == "__EMPTY__" ]]; then
      sudo networksetup -setdnsservers "${DNS_IFACE}" Empty >/dev/null 2>&1 || true
    else
      # shellcheck disable=SC2086
      sudo networksetup -setdnsservers "${DNS_IFACE}" ${DNS_BEFORE} >/dev/null 2>&1 || true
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
  if [[ "${OWN_SERVER}" -eq 1 && -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true
  rm -f "${CONTROL_SOCK}" 2>/dev/null || true
  dscacheutil -flushcache >/dev/null 2>&1 || true
  killall -HUP mDNSResponder >/dev/null 2>&1 || true
}
trap cleanup EXIT
set +m

if ! networksetup -getdnsservers "${DNS_IFACE}" >/dev/null 2>&1; then
  echo "error: network service '${DNS_IFACE}' not found" >&2
  networksetup -listallnetworkservices >&2 || true
  exit 1
fi
BEFORE_RAW="$(networksetup -getdnsservers "${DNS_IFACE}" || true)"
if echo "${BEFORE_RAW}" | grep -q "aren't any DNS"; then
  DNS_BEFORE="__EMPTY__"
else
  DNS_BEFORE="$(echo "${BEFORE_RAW}" | tr '\n' ' ' | xargs)"
fi

echo "==> build"
cargo build -q -p dodo-server -p dodo-helper -p dodo-client -p dodo-dns-stub

echo "==> QUIC server ${QUIC_ADDR}"
if ! ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1; then
  ./target/debug/dodo-server --listen "${QUIC_ADDR}" --datapath udp \
    >/tmp/dodo-server-oneclick.log 2>&1 &
  SERVER_PID=$!
  OWN_SERVER=1
  for _ in $(seq 1 40); do
    ./target/debug/dodo-client --ping --server "${QUIC_ADDR}" >/dev/null 2>&1 && break
    sleep 0.1
  done
fi

echo "==> helper (real utun)"
sudo rm -f "${HELPER_SOCK}" 2>/dev/null || true
sudo ./target/debug/dodo-helper --sock "${HELPER_SOCK}" --replace \
  >/tmp/dodo-helper-oneclick.log 2>&1 &
HELPER_PID=$!
for _ in $(seq 1 40); do [[ -S "${HELPER_SOCK}" ]] && break; sleep 0.05; done

echo "==> DNS stub :53 + fake-ip + control pave"
sudo ./target/debug/dodo-dns-stub \
  --listen 127.0.0.1:53 \
  --fake-ip \
  --control-sock "${CONTROL_SOCK}" \
  --records-file fixtures/dns-records.txt \
  >/tmp/dodo-dns-stub-oneclick.log 2>&1 &
STUB_PID=$!
sleep 0.2

echo "==> client --apply-netcfg --dns-stub 127.0.0.1:53"
rm -f "${CONTROL_SOCK}"
DODO_ROUTE_DEST="${ROUTE_DEST}" ./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --helper-sock "${HELPER_SOCK}" \
  --server "${QUIC_ADDR}" \
  --dns-stub 127.0.0.1:53 \
  --apply-netcfg \
  --replace \
  >"${CLIENT_LOG}" 2>&1 &
CLIENT_PID=$!
for _ in $(seq 1 60); do [[ -S "${CONTROL_SOCK}" ]] && break; sleep 0.05; done

# Stub was started before the control sock existed; restart so --control-sock connects.
sudo kill "${STUB_PID}" 2>/dev/null || true
sleep 0.1
sudo ./target/debug/dodo-dns-stub \
  --listen 127.0.0.1:53 \
  --fake-ip \
  --control-sock "${CONTROL_SOCK}" \
  --records-file fixtures/dns-records.txt \
  >/tmp/dodo-dns-stub-oneclick.log 2>&1 &
STUB_PID=$!
sleep 0.2

CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY'
import json, os, socket, sys
path = os.environ["CONTROL_SOCK"]

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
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
assert r.get("op") == "state" and r.get("connected") is True, r
tun = r.get("tun_name") or ""
assert tun.startswith("utun") or tun == "mock0", r
print(f"connected tun={tun}")
n = req({"op": "get_netcfg"})
assert n.get("op") == "netcfg", n
print("netcfg ok", "dns_keys=", list((n.get("dns") or {}).keys()))
PY

if [[ "${VERIFY}" -eq 1 ]]; then
  echo "PASS: one-click VPN verify (will restore on EXIT)"
  exit 0
fi

echo ""
echo "VPN up. Press Enter to disconnect and restore DNS/routes…"
read -r _
echo "PASS: one-click VPN session ended"
