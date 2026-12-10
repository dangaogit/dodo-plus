#!/bin/bash
# Exercise the shipping activation loop with simulated launchctl/endpoint results.
# All mutating system commands are replaced before sourcing the installer.
if [[ "${1:-}" == --fixture ]]; then
  scenario=$2
  shift 2
  enabled=0
  loaded=0
  cleared_paths="|"
  xattr() {
    if [[ "$1" == -d && "$2" == com.apple.quarantine && -n "${3:-}" ]]; then
      cleared_paths="${cleared_paths}${3}|"
      return 0
    fi
    return 1
  }
  launchctl() {
    case "$1" in
      print-disabled) echo '"app.dodoplus.helper" => disabled' ;;
      enable) enabled=1 ;;
      bootout) loaded=0 ;;
      bootstrap)
        [[ $enabled == 1 ]] || return 5
        if [[ "$scenario" == quarantined ]]; then
          [[ "$cleared_paths" == *"|/Library/PrivilegedHelperTools/${label}|"* ]] || return 5
          [[ "$cleared_paths" == *"|/Library/LaunchDaemons/${label}.plist|"* ]] || return 5
        fi
        if [[ "$label" == app.dodoplus.helper ]]; then
          if [[ "$scenario" == permanent || "$scenario" == transient && $attempt == 1 ]]; then return 5; fi
        fi
        loaded=1 ;;
      print) [[ $loaded == 1 ]] || return 3; printf '\tpid = 123\n' ;;
      kickstart) [[ $loaded == 1 ]] ;;
      *) return 2 ;;
    esac
  }
  nc() { cat >/dev/null; echo '{"op":"hello_ok"}'; }
  dig() { [[ "$scenario" != dns-down ]]; }
  lsof() {
    # Simulate no legacy app-spawned dodo-dns-stub when queried with -t.
    local arg
    for arg in "$@"; do
      if [[ "$arg" == -t ]]; then return 1; fi
    done
    return 0
  }
  ls() { return 0; }
  plutil() { [[ "$scenario" != bad-plist || "$label" != app.dodoplus.helper ]]; }
  test() { return 0; }
  install() { return 0; }
  rm() { return 0; }
  stat() { echo root; }
  log() { return 0; }
  sleep() { return 0; }
  unset SUDO_USER
  source "$(dirname "$0")/../deploy/macos/install-daemons.sh" "$@"
fi

set -eu
check() {
  local scenario="$1" expected="$2" status=0 output line
  shift 2
  output=$(/bin/bash "$0" --fixture "$scenario" 2>&1) || status=$?
  if [[ $status != "$expected" ]]; then echo "$output" >&2; exit 1; fi
  for line in "$@"; do
    if ! grep -Fq "$line" <<<"$output"; then echo "missing: $line" >&2; echo "$output" >&2; exit 1; fi
  done
  echo "ok: $scenario"
}
check disabled 0 'helper ready (attempt 1)' 'dns-stub ready (attempt 1)'
check quarantined 0 'helper ready (attempt 1)' 'dns-stub ready (attempt 1)'
check transient 0 'bootstrap failed (5)' 'Diagnostic state for app.dodoplus.helper' 'helper ready (attempt 2)'
check permanent 1 'attempt 2: bootstrap failed (5)' 'dns-stub ready (attempt 1)'
check bad-plist 1 'validate installed files failed' 'dns-stub ready (attempt 1)'
check dns-down 1 'helper ready (attempt 1)' 'dns-stub attempt 2: wait for running service and endpoint failed'

# Ensure empty lsof -t output never emits a spurious prepare-endpoint error.
clean=$(/bin/bash "$0" --fixture disabled 2>&1)
if grep -Fq 'prepare endpoint failed' <<<"$clean"; then
  echo "unexpected prepare endpoint failure:" >&2
  echo "$clean" >&2
  exit 1
fi
echo "ok: empty lsof does not fail prepare endpoint"

only=$(/bin/bash "$0" --fixture disabled --only app.dodoplus.dns-stub 2>&1)
[[ "$only" == *"dns-stub ready"* && "$only" != *"helper"* ]]
echo "ok: repair only the selected service"
