#!/usr/bin/env bash
# Read-only checks of an already-connected macOS client. Never installs routes.
set -euo pipefail
TUN_IFACE="${1:?Usage: verify-f1-ipv6-leak.sh utunN [DNS-server]}"
DNS_SERVER="${2:-127.0.0.1}"
[[ "$(uname -s)" == Darwin ]] || { echo 'Requires a real macOS IPv6 test network'; exit 1; }
[[ "$TUN_IFACE" =~ ^utun[0-9]+$ ]] || { echo 'Expected utunN'; exit 1; }
for dest in 2001:4860:4860::8888 2606:4700:4700::1111 9000::1; do
  actual="$(route -n get -inet6 "$dest" | awk '/interface:/ {print $2}')"
  [[ "$actual" == "$TUN_IFACE" ]] || { echo "FAIL: $dest uses $actual"; exit 1; }
done
for name in example.com ipv6.fixture.test; do
  reply="$(dig +time=2 +tries=1 AAAA "$name" "@$DNS_SERVER")"
  [[ "$reply" == *'status: NOERROR,'* && "$reply" == *'ANSWER: 0, AUTHORITY: 1,'* ]] &&
    awk '$3 == "IN" && $4 == "SOA" { found=1 } END { exit !found }' <<<"$reply" || {
      echo "$reply"; echo "FAIL: expected AAAA NODATA with SOA for $name"; exit 1;
    }
done
result=0
elapsed="$(curl -g -6 --noproxy '*' --connect-timeout 3 --max-time 3 -sS -o /dev/null \
  -w '%{time_total}' 'https://[2606:4700:4700::1111]')" || result=$?
[[ "$result" == 7 ]] || { echo "FAIL: expected immediate connect rejection (curl 7), got $result"; exit 1; }
LC_ALL=C awk -v t="$elapsed" 'BEGIN {
  printf "IPv6 connect rejection: %.3f ms\n", t * 1000
  exit !(t ~ /^[0-9]+([.][0-9]+)?$/ && t < 0.050)
}' || { echo 'FAIL: rejection must take less than 50 ms'; exit 1; }
cat <<'CHECKLIST'
Automated read-only checks passed; this is not full acceptance.
Still required on the authorized test host:
* Compare IPv6 routing/address tables before connect and after disconnect.
* Capture the physical interface for 60 seconds while browsing: no global
  outbound IPv6; distinguish link-local, multicast and allowed ULA traffic.
* Verify the link-local gateway and, if enabled, ULA LAN hosts remain reachable.
* Repeat cleanup after client termination to verify helper owner-watch recovery.
* Confirm AAAA answers and native IPv6 connectivity return after disconnect.
CHECKLIST
