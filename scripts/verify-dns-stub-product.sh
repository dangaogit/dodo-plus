#!/usr/bin/env bash
# #3 DNS stub productization: records-file, AAAA/TXT, fake-ip, route_decide联调.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test -q -p dodo-dns-stub
cargo build -q -p dodo-dns-stub -p dodo-helper -p dodo-client

LISTEN="127.0.0.1:15363"
PORT=15363
HELPER_SOCK=/tmp/dodo-plus-helper-dns-product.sock
CONTROL_SOCK=/tmp/dodo-plus-client-dns-product.sock
rm -f "${HELPER_SOCK}" "${CONTROL_SOCK}"

./target/debug/dodo-dns-stub \
  --listen "${LISTEN}" \
  --records-file fixtures/dns-records.txt \
  --fake-ip \
  >/tmp/dodo-dns-stub-product.log 2>&1 &
DPID=$!

./target/debug/dodo-helper --sock "${HELPER_SOCK}" --mock-tun --replace \
  >/tmp/dodo-helper-dns-product.log 2>&1 &
HPID=$!
./target/debug/dodo-client \
  --control-sock "${CONTROL_SOCK}" \
  --helper-sock "${HELPER_SOCK}" \
  --server 127.0.0.1:4433 \
  --no-helper \
  --dns-stub "${LISTEN}" \
  --replace \
  >/tmp/dodo-client-dns-product.log 2>&1 &
CPID=$!

cleanup() {
  kill "${CPID}" "${HPID}" "${DPID}" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 40); do [[ -S "${CONTROL_SOCK}" ]] && break; sleep 0.05; done
[[ -S "${CONTROL_SOCK}" ]] || { echo "control sock missing"; exit 1; }

PORT="${PORT}" CONTROL_SOCK="${CONTROL_SOCK}" python3 - <<'PY'
import json, os, socket, struct, sys

port = int(os.environ["PORT"])
cpath = os.environ["CONTROL_SOCK"]

def dns_query(name, qtype):
    labels = name.strip(".").split(".")
    q = bytearray(b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    for lab in labels:
        q.append(len(lab))
        q.extend(lab.encode())
    q.append(0)
    q.extend(struct.pack("!HH", qtype, 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(bytes(q), ("127.0.0.1", port))
    data, _ = s.recvfrom(512)
    s.close()
    return data

def rcode(d): return d[3] & 0x0F
def ancount(d): return struct.unpack("!H", d[6:8])[0]

# records-file A
d = dns_query("file.fixture.test", 1)
assert rcode(d) == 0 and ancount(d) == 1
assert d[-4:] == bytes([198, 51, 100, 30]), d[-4:]

# AAAA
d = dns_query("file6.fixture.test", 28)
assert rcode(d) == 0 and ancount(d) == 1
assert d[-16:] == bytes.fromhex("20010db8000000000000000000000030"), d[-16:].hex()

# TXT
d = dns_query("filetxt.fixture.test", 16)
assert rcode(d) == 0 and ancount(d) == 1
assert b"dodo-records-file" in d

# fake-ip for unknown A
d = dns_query("never.seen.fake.test", 1)
assert rcode(d) == 0 and d[-4] == 198 and d[-3] == 18
d2 = dns_query("never.seen.fake.test", 1)
assert d[-4:] == d2[-4:]

# built-in still works
d = dns_query("tunnel.fixture.test", 1)
assert rcode(d) == 0 and d[-4:] == bytes([198, 51, 100, 10])

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(cpath)
    s.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        buf += s.recv(65536)
    s.close()
    return json.loads(buf.split(b"\n", 1)[0])

r = req({"op": "load_config", "path": "fixtures/stub-rules.yaml"})
assert r.get("op") == "ok", r
r = req({"op": "resolve_dns", "name": "tunnel.fixture.test"})
assert r.get("op") == "dns_result" and r.get("ip") == "198.51.100.10", r
r = req({"op": "route_decide", "domain": "tunnel.fixture.test"})
assert r.get("op") == "route_result" and r.get("outbound") == "TUNNEL" and r.get("ip") == "198.51.100.10", r
r = req({"op": "route_decide", "domain": "direct.fixture.test"})
assert r.get("outbound") == "DIRECT" and r.get("ip") == "198.51.100.20", r
r = req({"op": "resolve_dns", "name": "file.fixture.test"})
assert r.get("ip") == "198.51.100.30", r
print("dns stub productization ok")
PY

echo "PASS: verify-dns-stub-product (#3)"
