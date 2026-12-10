#!/usr/bin/env bash
# #12 production deploy artifacts + admin health/metrics.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

test -f deploy/linux/dodo-server.service
test -f deploy/linux/server.example.yaml
test -f deploy/linux/install-server.sh
test -x scripts/package-linux-amd64.sh
test -f deploy/docker/docker-compose.prod.yml
test -f deploy/docker/Dockerfile.debian
test -f deploy/docker/Dockerfile.almalinux9
test -f docs/production-server.md

cargo build -q -p dodo-server
LISTEN=127.0.0.1:4477
ADMIN=/tmp/dodo-plus-server-admin-prod.sock
rm -f "${ADMIN}"
./target/debug/dodo-server \
  --listen "${LISTEN}" \
  --require-session \
  --dev-allow-any-token \
  --admin-sock "${ADMIN}" \
  >/tmp/dodo-server-prod-verify.log 2>&1 &
SPID=$!
cleanup() { kill "${SPID}" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 40); do [[ -S "${ADMIN}" ]] && break; sleep 0.05; done

ADMIN="${ADMIN}" python3 - <<'PY'
import os, socket
path = os.environ["ADMIN"]

def cmd(line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect(path)
    s.sendall((line + "\n").encode())
    buf = b""
    while True:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        if buf.endswith(b"\n"):
            break
    s.close()
    return buf.decode()

assert cmd("health").strip() == "ok"
m = cmd("metrics")
assert "dodo_sessions_active" in m
assert "dodo_fd_soft_limit" in m
print("admin health/metrics ok")
PY

# Optional docker build (skip when DODO_SKIP_DOCKER=1 or no docker)
if [[ "${DODO_SKIP_DOCKER:-}" != "1" ]] && command -v docker >/dev/null; then
  echo "==> docker build debian (may take a while)"
  docker build -q -f deploy/docker/Dockerfile.debian -t dodo-server:prod-verify . >/dev/null
  echo "docker debian image ok"
else
  echo "skip docker build"
fi

echo "PASS: verify-production-deploy (#12)"
