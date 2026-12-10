#!/usr/bin/env bash
# Generate local test TLS fixtures (CA + server cert/key + server.prod.yaml + client.prod.yaml)
# under gitignored fixtures/tls/ for local verification scripts.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p fixtures/tls
cd fixtures/tls

openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3650 \
  -subj '/CN=DodoPlus Test CA' 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj '/CN=www.example-cdn.com' 2>/dev/null
cat > san.cnf <<'EOF'
[req]
distinguished_name=req
[v3]
subjectAltName=DNS:www.example-cdn.com,DNS:localhost,IP:127.0.0.1
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -extfile san.cnf -extensions v3 2>/dev/null

python3 - <<'PY'
from pathlib import Path

def indent_pem(path: str) -> str:
    lines = Path(path).read_text().strip().splitlines()
    return "\n".join("    " + line for line in lines)

ca_pem = indent_pem("ca.crt")
cert_pem = indent_pem("server.crt")
key_pem = indent_pem("server.key")
# Argon2id hash of password "testpass" for isolated local test user "alice"
testpass_hash = "$argon2id$v=19$m=19456,t=2,p=1$k2FNFasyE6sYasO4f+MZvA$wYTjctc2RgyyzXmLXKUReW/gUD1lhB4ZaepsN9PyUJU"

Path("server.prod.yaml").write_text(
    f"""kind: server
listen: "127.0.0.1:9443"
datapath: udp
sni: www.example-cdn.com
tls:
  mode: inline
  ca: fixtures/tls/ca.crt
  cert_pem: |
{cert_pem}
  key_pem: |
{key_pem}
auth:
  require_session: true
  users:
    - name: alice
      password_hash: "{testpass_hash}"
  tokens:
    - machine-token-1
ech:
  enabled: true
alpn: dodo/0
"""
)

Path("client.prod.yaml").write_text(
    f"""kind: client
remote: "127.0.0.1:9443"
sni: www.example-cdn.com
tls:
  mode: inline
  ca_pem: |
{ca_pem}
auth:
  username: alice
  # password via UI / DODO_PASSWORD — not stored for prod samples
camouflage: "chrome_quic_v1:www.example-cdn.com"
ech:
  enabled: true
alpn: dodo/0
helper_sock: /tmp/dodo-plus-helper-prod-tls.sock
apply_netcfg: false
no_helper: true
no_tun_pump: true
dns_stub: "127.0.0.1:15353"
rules:
  mode: rule
  default_outbound: DIRECT
  outbounds:
    - name: DIRECT
      type: direct
    - name: PROXY
      type: tunnel
  rules:
    - domain: tunnel.fixture.test
      outbound: PROXY
"""
)
PY

echo "ok: fixtures/tls/{ca,server}.{crt,key} + {server,client}.prod.yaml"
