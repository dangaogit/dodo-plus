#!/usr/bin/env bash
# Issue a portable client profile from a server.yaml (OpenVPN .ovpn analogue).
#
# Examples:
#   DODO_PASSWORD='secret' ./scripts/issue-client-profile.sh \
#     --profile /etc/dodo-plus/server.yaml \
#     --remote vpn.example.com:443 \
#     --username alice \
#     --add-user \
#     -o alice.dodo.yaml
#
#   # CA file override when server.yaml has no tls.ca:
#   ./scripts/issue-client-profile.sh --profile server.yaml --remote 1.2.3.4:443 \
#     --sni www.cdn.example --ca /etc/dodo-plus/certs/ca.crt -o client.yaml
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PROFILE=""
REMOTE=""
USERNAME=""
PASSWORD="${DODO_PASSWORD:-}"
ADD_USER=0
CA=""
SNI=""
OUT=""
HELPER_SOCK="/var/run/dodo-plus/helper.sock"
SESSION_TOKEN=""
NO_HELPER=0
BIN="${DODO_SERVER_BIN:-${ROOT}/target/debug/dodo-server}"

usage() {
  sed -n '2,16p' "$0" | tr -d '#'
  exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --remote) REMOTE="$2"; shift 2 ;;
    --username) USERNAME="$2"; shift 2 ;;
    --password) PASSWORD="$2"; shift 2 ;;
    --add-user) ADD_USER=1; shift ;;
    --ca) CA="$2"; shift 2 ;;
    --sni) SNI="$2"; shift 2 ;;
    -o|--out) OUT="$2"; shift 2 ;;
    --helper-sock) HELPER_SOCK="$2"; shift 2 ;;
    --session-token) SESSION_TOKEN="$2"; shift 2 ;;
    --no-helper) NO_HELPER=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown arg: $1" >&2; usage 1 ;;
  esac
done

[[ -n "${PROFILE}" ]] || { echo "error: --profile required" >&2; exit 1; }
[[ -n "${REMOTE}" ]] || { echo "error: --remote required" >&2; exit 1; }

if [[ ! -x "${BIN}" ]]; then
  cargo build -q -p dodo-server
  BIN="${ROOT}/target/debug/dodo-server"
fi

ARGS=(--profile "${PROFILE}" --issue-client-profile --remote "${REMOTE}" --helper-sock "${HELPER_SOCK}")
[[ -n "${USERNAME}" ]] && ARGS+=(--username "${USERNAME}")
[[ -n "${SNI}" ]] && ARGS+=(--sni "${SNI}")
[[ -n "${CA}" ]] && ARGS+=(--ca "${CA}")
[[ -n "${SESSION_TOKEN}" ]] && ARGS+=(--session-token "${SESSION_TOKEN}")
[[ -n "${OUT}" ]] && ARGS+=(-o "${OUT}")
[[ "${NO_HELPER}" -eq 1 ]] && ARGS+=(--no-helper)

if [[ "${ADD_USER}" -eq 1 ]]; then
  [[ -n "${USERNAME}" ]] || { echo "error: --add-user needs --username" >&2; exit 1; }
  [[ -n "${PASSWORD}" ]] || { echo "error: --add-user needs --password or DODO_PASSWORD" >&2; exit 1; }
  export DODO_PASSWORD="${PASSWORD}"
  ARGS+=(--add-user)
fi

if [[ -n "${OUT}" ]]; then
  umask 077
fi

exec "${BIN}" "${ARGS[@]}"
