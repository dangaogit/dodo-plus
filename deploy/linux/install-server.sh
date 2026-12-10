#!/usr/bin/env bash
# Install dodo-server on AlmaLinux 9 or Debian-series (systemd).
# Run as root on the target host after copying a release binary or building.
#
# Layout: this script lives at <root>/deploy/linux/install-server.sh
#   - packaged: <root>/bin/dodo-server
#   - from source: <root>/target/release/dodo-server
set -euo pipefail

LINUX_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${LINUX_DIR}/../.." && pwd)"
BIN_SRC="${DODO_SERVER_BIN:-}"
PREFIX="${PREFIX:-/usr/local}"

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E "$0" "$@"
fi

if [[ -z "${BIN_SRC}" ]]; then
  if [[ -x "${ROOT}/bin/dodo-server" ]]; then
    BIN_SRC="${ROOT}/bin/dodo-server"
  elif [[ -x "${ROOT}/target/release/dodo-server" ]]; then
    BIN_SRC="${ROOT}/target/release/dodo-server"
  else
    BIN_SRC="${ROOT}/target/release/dodo-server"
  fi
fi

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "==> building release dodo-server"
  if command -v cargo >/dev/null; then
    (cd "${ROOT}" && cargo build -q --release -p dodo-server)
    BIN_SRC="${ROOT}/target/release/dodo-server"
  else
    echo "error: ${BIN_SRC} missing and cargo not found" >&2
    echo "hint: set DODO_SERVER_BIN=/path/to/dodo-server or unpack a linux-amd64 package" >&2
    exit 1
  fi
fi

EXAMPLE_YAML="${LINUX_DIR}/server.example.yaml"
UNIT_FILE="${LINUX_DIR}/dodo-server.service"
# Fallback: package root copies (package-linux-amd64.sh places these).
if [[ ! -f "${EXAMPLE_YAML}" && -f "${ROOT}/server.example.yaml" ]]; then
  EXAMPLE_YAML="${ROOT}/server.example.yaml"
fi
if [[ ! -f "${UNIT_FILE}" && -f "${ROOT}/dodo-server.service" ]]; then
  UNIT_FILE="${ROOT}/dodo-server.service"
fi
if [[ ! -f "${EXAMPLE_YAML}" ]]; then
  echo "error: missing server.example.yaml (looked in ${LINUX_DIR} and ${ROOT})" >&2
  exit 1
fi
if [[ ! -f "${UNIT_FILE}" ]]; then
  echo "error: missing dodo-server.service (looked in ${LINUX_DIR} and ${ROOT})" >&2
  exit 1
fi

id -u dodo >/dev/null 2>&1 || useradd --system --home /var/lib/dodo-plus --shell /usr/sbin/nologin dodo
install -d -m 0755 /etc/dodo-plus /var/lib/dodo-plus /var/log/dodo-plus /run/dodo-plus
# Certs readable by service user `dodo` (group), not world-readable.
install -d -m 0750 -o root -g dodo /etc/dodo-plus/certs
install -m 0755 "${BIN_SRC}" "${PREFIX}/bin/dodo-server"
if [[ ! -f /etc/dodo-plus/server.yaml ]]; then
  install -m 0640 -o root -g dodo "${EXAMPLE_YAML}" /etc/dodo-plus/server.yaml
fi
install -m 0644 "${UNIT_FILE}" /etc/systemd/system/dodo-server.service
chown -R dodo:dodo /var/lib/dodo-plus /var/log/dodo-plus /run/dodo-plus
# If certs already exist, ensure dodo can read them.
if compgen -G "/etc/dodo-plus/certs/*" >/dev/null; then
  chown root:dodo /etc/dodo-plus/certs /etc/dodo-plus/certs/* 2>/dev/null || true
  chmod 0750 /etc/dodo-plus/certs
  chmod 0640 /etc/dodo-plus/certs/* 2>/dev/null || true
fi

systemctl daemon-reload
systemctl enable dodo-server.service
echo "ok: installed. Place TLS cert/key under /etc/dodo-plus/certs/ then:"
echo "    sudo chown root:dodo /etc/dodo-plus/certs/*"
echo "    sudo chmod 640 /etc/dodo-plus/certs/*"
echo "    sudo chmod 750 /etc/dodo-plus/certs"
echo "    systemctl start dodo-server"
echo "    echo health | socat - UNIX-CONNECT:/run/dodo-plus/server-admin.sock"
