#!/usr/bin/env bash
# P10 DNS stub on :5353 — does not change system Wi-Fi DNS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STUB_PID=""
LISTEN="127.0.0.1:15353"
PORT=15353

cleanup() {
  if [[ -n "${STUB_PID}" ]] && kill -0 "${STUB_PID}" 2>/dev/null; then
    kill "${STUB_PID}" 2>/dev/null || true
    wait "${STUB_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "==> cargo test -p dodo-dns-stub"
cargo test -p dodo-dns-stub

echo "==> build dodo-dns-stub"
cargo build -q -p dodo-dns-stub

./target/debug/dodo-dns-stub \
  --listen "${LISTEN}" \
  --record example.com=93.184.216.34 \
  --record tunnel.fixture.test=10.66.0.1 \
  >/tmp/dodo-dns-stub-p10-verify.log 2>&1 &
STUB_PID=$!

ready=0
for _ in $(seq 1 40); do
  if python3 - <<PY >/dev/null 2>&1
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.2)
# minimal query for example.com A
q=bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
s.sendto(q, ("127.0.0.1", ${PORT}))
data,_=s.recvfrom(512)
assert data[3]&0x0f==0 and data[6:8]==b"\\x00\\x01"
PY
  then
    ready=1
    break
  fi
  sleep 0.1
done
if [[ "${ready}" -ne 1 ]]; then
  echo "error: dns stub not ready" >&2
  cat /tmp/dodo-dns-stub-p10-verify.log >&2 || true
  exit 1
fi

echo "==> dig/python A + NXDOMAIN"
python3 - <<'PY'
import socket, struct, sys

def query(name, port=15353):
    labels = name.strip(".").split(".")
    q = bytearray(b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    for lab in labels:
        q.append(len(lab))
        q.extend(lab.encode())
    q.append(0)
    q.extend(struct.pack("!HH", 1, 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(bytes(q), ("127.0.0.1", port))
    data, _ = s.recvfrom(512)
    s.close()
    return data

def rcode(data):
    return data[3] & 0x0F

def ancount(data):
    return struct.unpack("!H", data[6:8])[0]

def last_a(data):
    # stub packs A octets at end
    return ".".join(str(b) for b in data[-4:])

d = query("example.com")
if rcode(d) != 0 or ancount(d) != 1 or last_a(d) != "93.184.216.34":
    print(f"error: example.com -> rcode={rcode(d)} an={ancount(d)} {last_a(d)}", file=sys.stderr)
    sys.exit(1)
print("ok: example.com A 93.184.216.34")

d = query("tunnel.fixture.test")
if rcode(d) != 0 or last_a(d) != "10.66.0.1":
    print(f"error: tunnel.fixture.test -> {last_a(d)}", file=sys.stderr)
    sys.exit(1)
print("ok: tunnel.fixture.test A 10.66.0.1")

d = query("missing.nowhere")
if rcode(d) != 3 or ancount(d) != 0:
    print(f"error: expected NXDOMAIN, got rcode={rcode(d)} an={ancount(d)}", file=sys.stderr)
    sys.exit(1)
print("ok: missing.nowhere NXDOMAIN")

print("P10 dns stub OK (system DNS untouched)")
PY
