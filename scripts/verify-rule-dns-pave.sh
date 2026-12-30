#!/usr/bin/env bash
# Rule-mode DNS answer → host-route pave (legacy dodo EnsureHostRoute path).
# Mock helper — no sudo.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STATE_DIR="$(mktemp -d)"
export DODO_STATE_DIR="${STATE_DIR}"
SPID=""
HPID=""
CPID=""
DPID=""
RULES_YAML=""
cleanup() {
  for pid in "${CPID}" "${HPID}" "${SPID}" "${DPID}"; do
    [[ -n "${pid}" ]] && kill "${pid}" 2>/dev/null || true
  done
  [[ -n "${RULES_YAML}" ]] && rm -f "${RULES_YAML}"
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

cargo test -q -p dodo-client dns_pave
cargo test -q -p dodo-bridge notify_dns_answers
cargo build -q -p dodo-helper -p dodo-client -p dodo-server -p dodo-dns-stub

HELPER=/tmp/dodo-plus-helper-dns-pave.sock
CONTROL=/tmp/dodo-plus-client-dns-pave.sock
STUB_LISTEN=127.0.0.1:18553
LISTEN=127.0.0.1:4467
rm -f "${HELPER}" "${CONTROL}"

# The PROXY lookup reaches the loopback fixture through this test server.
./target/debug/dodo-server --listen "${LISTEN}" --datapath udp --allow-local-egress \
  >/tmp/dodo-server-dns-pave.log 2>&1 &
SPID=$!
./target/debug/dodo-helper --sock "${HELPER}" --mock-tun --replace \
  >/tmp/dodo-helper-dns-pave.log 2>&1 &
HPID=$!

RULES_YAML=$(mktemp)
cat >"${RULES_YAML}" <<EOF
mode: rule
default_outbound: DIRECT
outbounds:
  - name: DIRECT
    type: direct
    dns_server: "${STUB_LISTEN}"
  - name: PROXY
    type: tunnel
    dns_server: "${STUB_LISTEN}"
dns:
  default:
    server: "${STUB_LISTEN}"
    via: DIRECT
rules:
  - domain: tunnel.fixture.test
    outbound: PROXY
EOF

DODO_DNS_PAVE=1 DODO_ROUTE_DEST=198.51.100.99 DODO_ROUTE_GATEWAY=10.0.0.1 \
./target/debug/dodo-client \
  --control-sock "${CONTROL}" \
  --helper-sock "${HELPER}" \
  --server "${LISTEN}" \
  --dns-stub "${STUB_LISTEN}" \
  --apply-netcfg \
  --replace \
  >/tmp/dodo-client-dns-pave.log 2>&1 &
CPID=$!

# Act as a standalone upstream for both outbounds. Never send misses back
# to the client or forward them to public resolvers.
./target/debug/dodo-dns-stub \
  --listen "${STUB_LISTEN}" --test-fixtures --no-forward \
  >/tmp/dodo-dns-stub-dns-pave.log 2>&1 &
DPID=$!

for _ in $(seq 1 50); do [[ -S "${CONTROL}" ]] && break; sleep 0.05; done

CONTROL="${CONTROL}" RULES_YAML="${RULES_YAML}" STUB_LISTEN="${STUB_LISTEN}" python3 - <<'PY'
import json, os, socket, time

path = os.environ["CONTROL"]
rules = open(os.environ["RULES_YAML"]).read()
stub = os.environ["STUB_LISTEN"]

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15)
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

def get_routes():
    n = req({"op": "get_netcfg"})
    assert n.get("op") == "netcfg" and n["mock"], n
    return n["routes"]

def wait_for_route(ip, present):
    deadline = time.monotonic() + 5
    while True:
        routes = get_routes()
        if (ip in routes) == present:
            return routes
        if time.monotonic() >= deadline:
            raise AssertionError(f"expected {ip} present={present}, got {routes}")
        time.sleep(0.1)

r = req({"op": "connect"})
assert r.get("connected") is True, r
assert (r.get("tun_name") or "").startswith("mock") or r.get("tun_name"), r

r = req({"op": "set_mode", "mode": "rule"})
assert r.get("op") in ("ok", "state"), r

r = req({"op": "put_config_yaml", "yaml": rules})
assert r.get("op") == "ok", r

# Direct notify: PROXY domain A → paved
r = req({
    "op": "notify_dns_answers",
    "domain": "tunnel.fixture.test",
    "ips": ["203.0.113.10", "10.0.0.9"],
})
assert r.get("op") == "ok", r
routes = get_routes()
assert "203.0.113.10" in routes, routes
assert "10.0.0.9" not in routes, routes  # private skipped

# dns_query routing decision (outbound-aware)
dq = req({"op": "dns_query", "name": "tunnel.fixture.test"})
assert dq.get("op") == "dns_query_result", dq
assert dq.get("via_tunnel") is True, dq
assert dq.get("outbound") == "PROXY", dq
assert dq["upstream"] in (stub, "fake-ip") and dq["ips"], dq
# Fake-IP sessions resolve the real A record in the background.
wait_for_route("198.51.100.10", True)

dq2 = req({"op": "dns_query", "name": "direct.fixture.test"})
assert dq2.get("op") == "dns_query_result", dq2
assert dq2.get("via_tunnel") is False, dq2
assert dq2.get("outbound") == "DIRECT", dq2
assert dq2["upstream"] == stub and dq2["ips"] == ["198.51.100.20"], dq2

# DIRECT domain → not paved
r = req({
    "op": "notify_dns_answers",
    "domain": "direct.fixture.test",
    "ips": ["203.0.113.20"],
})
assert r.get("op") == "ok", r
routes = get_routes()
assert "203.0.113.20" not in routes and "198.51.100.20" not in routes, routes

r = req({"op": "disconnect"})
assert r.get("op") in ("ok", "state"), r
# macOS keeps capture for a 2s reconnect grace before ResetNetcfg.
routes = wait_for_route("203.0.113.10", False)
assert "198.51.100.10" not in routes, routes
print("dns pave ok")
PY

echo "PASS: verify-rule-dns-pave"
