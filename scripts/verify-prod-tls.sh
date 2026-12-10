#!/usr/bin/env bash
# Production TLS path: CA verify + AUTH + wrong-CA fails. No sudo / no TUN.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STATE_DIR="$(mktemp -d)"
export DODO_STATE_DIR="${STATE_DIR}"
trap 'rm -rf "${STATE_DIR}"' EXIT

if [[ ! -f fixtures/tls/server.prod.yaml || ! -f fixtures/tls/client.prod.yaml ]]; then
  ./scripts/gen-prod-tls-fixtures.sh
fi

cargo build -q -p dodo-server -p dodo-client

LISTEN="127.0.0.1:9443"
ADMIN="/tmp/dodo-plus-prod-tls-admin.sock"
rm -f "${ADMIN}"

./target/debug/dodo-server --profile fixtures/tls/server.prod.yaml \
  --admin-sock "${ADMIN}" \
  >/tmp/dodo-server-prod-tls.log 2>&1 &
SPID=$!
cleanup() {
  kill "${SPID}" 2>/dev/null || true
  rm -rf "${STATE_DIR}"
}
trap cleanup EXIT

for _ in $(seq 1 50); do
  if ./target/debug/dodo-client --ping --profile fixtures/tls/client.prod.yaml >/tmp/dodo-ping-prod.out 2>&1; then
    break
  fi
  sleep 0.1
done
grep -q '^ok ' /tmp/dodo-ping-prod.out

# AUTH success
CONTROL=/tmp/dodo-plus-client-prod-tls.sock
rm -f "${CONTROL}"
DODO_PASSWORD=testpass ./target/debug/dodo-client \
  --profile fixtures/tls/client.prod.yaml \
  --control-sock "${CONTROL}" \
  --username alice \
  --password testpass \
  --replace \
  >/tmp/dodo-client-prod-tls.log 2>&1 &
CPID=$!
cleanup2() {
  kill "${CPID}" "${SPID}" 2>/dev/null || true
  rm -rf "${STATE_DIR}"
}
trap cleanup2 EXIT
for _ in $(seq 1 40); do [[ -S "${CONTROL}" ]] && break; sleep 0.05; done

python3 - <<'PY'
import json, socket, os, sys
path = "/tmp/dodo-plus-client-prod-tls.sock"

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(path)
    s.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        buf += s.recv(65536)
    s.close()
    return json.loads(buf.split(b"\n", 1)[0])

r = req({"op": "connect"})
assert r.get("op") == "state" and r.get("connected") is True, r
r = req({"op": "disconnect"})
assert r.get("connected") is False, r
print("auth connect ok")
PY

# Wrong password must fail
DODO_PASSWORD=wrong ./target/debug/dodo-client \
  --profile fixtures/tls/client.prod.yaml \
  --control-sock /tmp/dodo-plus-client-prod-tls-bad.sock \
  --username alice \
  --password wrong \
  --replace \
  >/tmp/dodo-client-prod-tls-bad.log 2>&1 &
BPID=$!
cleanup3() {
  kill "${BPID}" "${CPID}" "${SPID}" 2>/dev/null || true
  rm -rf "${STATE_DIR}"
}
trap cleanup3 EXIT
for _ in $(seq 1 40); do [[ -S /tmp/dodo-plus-client-prod-tls-bad.sock ]] && break; sleep 0.05; done
python3 - <<'PY'
import json, socket
path = "/tmp/dodo-plus-client-prod-tls-bad.sock"

def req(obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(path)
    s.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        buf += s.recv(65536)
    s.close()
    return json.loads(buf.split(b"\n", 1)[0])

r = req({"op": "connect"})
assert r.get("op") == "error", r
print("wrong password rejected")
PY

# Wrong CA must fail ping
python3 - <<'PY'
from pathlib import Path
import subprocess, textwrap, tempfile, os
root = Path.cwd()
# self-signed unrelated CA
bad = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
ca = """-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKHBhvQY0ZxMMA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNVBAMMCWJh
ZC1jYS10ZXN0MB4XDTI0MDEwMTAwMDAwMFoXDTM0MDEwMTAwMDAwMFowFDESMBAG
A1UEAwwJYmFkLWNhLXRlc3QwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAKx+
placeholderinvalidcertcontentxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
AgMBAAEwDQYJKoZIhvcNAQELBQADgYEAplaceholder=
-----END CERTIFICATE-----
"""
# Instead: reuse server cert as "ca" which won't chain-verify the same end-entity properly for a different leaf —
# simpler: generate a second unrelated CA with openssl and embed.
import subprocess, os
td = tempfile.mkdtemp()
subprocess.check_call(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',f'{td}/bad.key','-out',f'{td}/bad.crt','-days','1','-subj','/CN=bad'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
bad_ca = open(f'{td}/bad.crt').read()
src = open(root/'fixtures/tls/client.prod.yaml').read()
# replace ca_pem block naively: write new file
out = []
lines = src.splitlines()
i=0
while i < len(lines):
    if lines[i].strip() == 'ca_pem: |':
        out.append(lines[i])
        i += 1
        while i < len(lines) and (lines[i].startswith('    ') or lines[i].startswith('\t')):
            i += 1
        for l in bad_ca.strip().splitlines():
            out.append('    ' + l)
        continue
    out.append(lines[i]); i += 1
path = f'{td}/client.badca.yaml'
open(path,'w').write('\n'.join(out)+'\n')
r = subprocess.run([str(root/'target/debug/dodo-client'),'--ping','--profile',path], capture_output=True, text=True)
assert r.returncode != 0, r.stdout+r.stderr
print("wrong CA rejected")
PY

echo "OK verify-prod-tls"
