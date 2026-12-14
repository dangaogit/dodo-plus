#!/usr/bin/env bash
# Closed loop: add-user + issue client YAML + verify + AUTH connect.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ ! -f fixtures/tls/server.prod.yaml || ! -f fixtures/tls/ca.crt ]]; then
  ./scripts/gen-prod-tls-fixtures.sh
fi

cargo build -q -p dodo-server -p dodo-client

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
cp fixtures/tls/server.prod.yaml "${TMP}/server.yaml"
# rewrite ca path absolute for temp copy, and move inline accounts into users.yaml
python3 - <<PY
import re
from pathlib import Path
root = Path("${ROOT}")
p = Path("${TMP}/server.yaml")
t = p.read_text().replace("ca: fixtures/tls/ca.crt", f"ca: {root/'fixtures/tls/ca.crt'}")
m = re.search(
    r"auth:\n  require_session: true\n  users:\n    - name: alice\n      password_hash: \"([^\"]+)\"\n  tokens:\n    - machine-token-1\n",
    t,
)
if not m:
    raise SystemExit("fixture auth block not found")
users = (
    "users:\n"
    f"  - name: alice\n    password_hash: \"{m.group(1)}\"\n    enabled: true\n"
    "tokens:\n"
    "  - machine-token-1\n"
)
t = t[:m.start()] + "auth:\n  require_session: true\n  users_file: users.yaml\n" + t[m.end():]
p.write_text(t)
Path("${TMP}/users.yaml").write_text(users)
before = p.read_bytes()
Path("${TMP}/server.before-add").write_bytes(before)
PY

./scripts/issue-client-profile.sh \
  --profile "${TMP}/server.yaml" \
  --remote "127.0.0.1:9443" \
  --sni www.example-cdn.com \
  --username bob \
  --password 'bob-secret' \
  --add-user \
  --helper-sock /tmp/dodo-plus-helper-issue.sock \
  --no-helper \
  -o "${TMP}/bob.dodo.yaml"

grep -q 'kind: client' "${TMP}/bob.dodo.yaml"
grep -q 'BEGIN CERTIFICATE' "${TMP}/bob.dodo.yaml"
grep -q 'username: bob' "${TMP}/bob.dodo.yaml"
grep -q 'name: bob' "${TMP}/users.yaml"
cmp -s "${TMP}/server.before-add" "${TMP}/server.yaml"

./target/debug/dodo-client --verify-config "${TMP}/bob.dodo.yaml" | grep -q '^ok '

# live AUTH with issued profile
./target/debug/dodo-server --profile "${TMP}/server.yaml" \
  --admin-sock "${TMP}/admin.sock" \
  >/tmp/dodo-server-issue.log 2>&1 &
SPID=$!
cleanup() { kill "${SPID}" 2>/dev/null || true; rm -rf "${TMP}"; }
trap cleanup EXIT

for _ in $(seq 1 50); do
  if ./target/debug/dodo-client --ping --profile "${TMP}/bob.dodo.yaml" >/tmp/dodo-ping-issue.out 2>&1; then
    break
  fi
  sleep 0.1
done
grep -q '^ok ' /tmp/dodo-ping-issue.out

CONTROL="${TMP}/client.sock"
./target/debug/dodo-client \
  --profile "${TMP}/bob.dodo.yaml" \
  --control-sock "${CONTROL}" \
  --username bob \
  --password 'bob-secret' \
  --replace \
  >/tmp/dodo-client-issue.log 2>&1 &
CPID=$!
trap 'kill "${CPID}" "${SPID}" 2>/dev/null || true; rm -rf "${TMP}"' EXIT
for _ in $(seq 1 40); do [[ -S "${CONTROL}" ]] && break; sleep 0.05; done

CONTROL="${CONTROL}" python3 - <<'PY'
import json, os, socket
path = os.environ["CONTROL"]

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
req({"op": "disconnect"})
print("issued profile connect ok")
PY

echo "PASS: verify-issue-client"
