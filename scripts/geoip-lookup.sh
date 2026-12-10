#!/usr/bin/env bash
# Lookup ISO country code from GeoLite2-Country.mmdb (MaxMind).
# Usage:
#   ./scripts/geoip-lookup.sh 114.114.114.114
#   ./scripts/geoip-lookup.sh --cn 223.5.5.5          # exit 0 if CN, else 1
#   ./scripts/geoip-lookup.sh --cn 8.8.8.8 1.1.1.1   # all must be CN
#   echo -e '8.8.8.8\n223.5.5.5' | ./scripts/geoip-lookup.sh --cn
#
# Env:
#   GEOIP_DB / DODO_GEOIP_DB  path to .mmdb
#     default: ~/.config/dodo-plus/GeoLite2-Country.mmdb
set -euo pipefail

DB="${DODO_GEOIP_DB:-${GEOIP_DB:-${HOME}/.config/dodo-plus/GeoLite2-Country.mmdb}}"
CHECK_CN=0

usage() {
  sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage ;;
    --cn) CHECK_CN=1; shift ;;
    --db) DB="${2:?}"; shift 2 ;;
    --) shift; break ;;
    -*) echo "unknown option: $1" >&2; usage ;;
    *) break ;;
  esac
done

if [[ ! -f "$DB" ]]; then
  echo "GeoIP DB not found: $DB" >&2
  exit 2
fi
if ! command -v mmdblookup >/dev/null 2>&1; then
  echo "mmdblookup not found (brew install libmaxminddb)" >&2
  exit 2
fi

# Prefer country.iso_code; fall back to registered_country (e.g. anycast like 1.1.1.1).
iso_code() {
  local ip="$1" raw
  raw="$(mmdblookup --file "$DB" --ip "$ip" country iso_code 2>/dev/null || true)"
  if [[ -z "$raw" ]] || ! grep -q '"[A-Z][A-Z]"' <<<"$raw"; then
    raw="$(mmdblookup --file "$DB" --ip "$ip" registered_country iso_code 2>/dev/null || true)"
  fi
  sed -n 's/.*"\([A-Z][A-Z]\)".*/\1/p' <<<"$raw" | head -1
}

lookup_one() {
  local ip="$1" code
  if [[ ! "$ip" =~ ^[0-9a-fA-F:.]+$ ]]; then
    echo "invalid IP: $ip" >&2
    return 2
  fi
  code="$(iso_code "$ip")"
  if [[ -z "$code" ]]; then
    echo "${ip}: unknown"
    return 1
  fi
  if [[ "$CHECK_CN" -eq 1 ]]; then
    if [[ "$code" == "CN" ]]; then
      echo "${ip}: CN (yes)"
      return 0
    fi
    echo "${ip}: ${code} (no)"
    return 1
  fi
  echo "${ip}: ${code}"
  return 0
}

IPS=("$@")
if [[ ${#IPS[@]} -eq 0 ]]; then
  if [[ -t 0 ]]; then
    usage
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    line="$(echo "$line" | xargs)"
    [[ -z "$line" ]] && continue
    IPS+=("$line")
  done
fi

rc=0
for ip in "${IPS[@]}"; do
  if ! lookup_one "$ip"; then
    rc=1
  fi
done
exit "$rc"
