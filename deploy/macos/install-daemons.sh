#!/bin/bash
# Invoked by the app, the CLI installer, and the pkg postinstall.
# With arguments, copy the supplied binaries/plists and write their version stamps.
# With no arguments, activate the files already installed by the pkg.
set -uo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
labels=(app.dodoplus.helper app.dodoplus.dns-stub)
sock=/var/run/dodo-plus/helper.sock

snapshot() {
  local label="$1" job
  echo "Diagnostic state for ${label}:" >&2
  launchctl print-disabled system | grep -F "\"$label\"" >&2 || true
  if job=$(launchctl print "system/$label" 2>&1); then
    echo "$job" | awk '/^[[:space:]]*(state|pid|last exit code|last terminating signal|program) =/' >&2
  else
    echo "$job" >&2
  fi
  plutil -lint "/Library/LaunchDaemons/$label.plist" >&2
  ls -ld "/Library/LaunchDaemons/$label.plist" "/Library/PrivilegedHelperTools/$label" >&2
  if [[ "$label" == app.dodoplus.helper ]]; then
    ls -ld /var/run/dodo-plus "$sock" >&2
  else
    lsof -nP -iUDP:53 2>/dev/null | head -n 8 >&2
  fi
  return 0
}

endpoint_ready() {
  if [[ "$1" == app.dodoplus.helper ]]; then
    local probe=(nc -U -w 1 "$sock")
    local user="${SUDO_USER:-}"
    if [[ -z "$user" ]]; then user=$(stat -f %Su /dev/console); fi
    if [[ $EUID == 0 && -n "$user" && "$user" != root ]]; then
      probe=(sudo -u "$user" "${probe[@]}")
    fi
    printf '{"op":"hello","helper":0}\n' | "${probe[@]}" 2>/dev/null | grep -F '"op":"hello_ok"' >/dev/null
  else
    lsof -nP -a -p "$2" -iUDP:53 >/dev/null 2>&1 &&
      dig +time=1 +tries=1 +short @127.0.0.1 -p 53 example.com A >/dev/null 2>&1
  fi
}

activate() {
  local label="$1" target="system/$1" plist="/Library/LaunchDaemons/$1.plist"
  local bin="/Library/PrivilegedHelperTools/$1" i pid
  shift
  if [[ $# -gt 0 ]]; then
    local src="$1" definition="$3"
    if [[ "$label" == app.dodoplus.dns-stub ]]; then
      src="$2"
      definition="$4"
    fi
    stage="validate bundled plist"
    plutil -lint "$definition"
    stage="verify binary code signature"
    if [[ "${DODO_REQUIRE_CODESIGN:-0}" == "1" ]]; then
      codesign --verify --strict "$src"
      if codesign -dv "$src" 2>&1 | grep -q '^Signature=adhoc$'; then
        echo "error: adhoc signature rejected when DODO_REQUIRE_CODESIGN=1 ($src)" >&2
        return 1
      fi
    elif cs_info=$(codesign -dv "$src" 2>&1); then
      if ! printf '%s\n' "$cs_info" | grep -q '^Signature=adhoc$'; then
        codesign --verify --strict "$src"
      fi
    fi
    stage="install binary and plist"
    install -d -m 0755 /Library/PrivilegedHelperTools
    install -m 0755 "$src" "$bin"
    install -m 0644 "$definition" "$plist"
    stage="write version stamp"
    local digest
    digest=$(shasum -a 256 "$bin")
    printf 'version=%s\ngit_sha=%s\ngit_dirty=%s\nsha256=%s\nbuilt=%s\n' \
      "$5" "$6" "$7" "${digest%% *}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$bin.version"
    chmod 0644 "$bin.version"
  fi
  stage="clear quarantine attributes"
  xattr -d com.apple.quarantine "$bin" 2>/dev/null || true
  xattr -d com.apple.quarantine "$plist" 2>/dev/null || true
  stage="validate installed files"
  test -x "$bin"
  plutil -lint "$plist"
  stage=enable
  launchctl enable "$target"
  stage=bootout
  if launchctl print "$target" >/dev/null 2>&1; then
    launchctl bootout "$target"
    for ((i=0; i<20; i++)); do
      launchctl print "$target" >/dev/null 2>&1 || break
      sleep 0.1
    done
    if launchctl print "$target" >/dev/null 2>&1; then return 1; fi
  fi
  stage="prepare endpoint"
  local log_file="/var/log/dodo-plus-helper.log"
  if [[ "$label" == app.dodoplus.dns-stub ]]; then
    log_file="/var/log/dodo-plus-dns-stub.log"
  fi
  if [[ -L "$log_file" ]]; then
    rm -f "$log_file"
  fi
  if [[ ! -e "$log_file" ]]; then
    (umask 077 && : > "$log_file")
  fi
  chown root:wheel "$log_file"
  chmod 0600 "$log_file"
  if [[ "$label" == app.dodoplus.helper ]]; then
    install -d -m 0755 /var/run/dodo-plus
    rm -f "$sock" "$sock.lock" "$sock.pid"
  else
    # Retire the previous app-spawned Dodo stub if it still owns port 53.
    local old_pid old_pids
    old_pids=$(lsof -nP -a -c '/^dodo-dns-stub$/' -iUDP:53 -t 2>/dev/null || true)
    for old_pid in $old_pids; do
      if [[ "$old_pid" =~ ^[1-9][0-9]*$ ]]; then
        kill "$old_pid" || ! kill -0 "$old_pid" 2>/dev/null
      fi
    done
  fi
  stage=bootstrap
  launchctl bootstrap system "$plist"
  stage=kickstart
  launchctl kickstart "$target"
  stage="wait for running service and endpoint"
  for ((i=0; i<20; i++)); do
    pid=$(launchctl print "$target" 2>/dev/null | awk '/^\tpid = / {print $3}') || pid=""
    if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && endpoint_ready "$label" "$pid"; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

# Run each attempt with errexit outside an if/|| context (Bash otherwise
# suppresses errexit inside functions). A failed job never skips its peer.
if [[ "${1:-}" == --status ]]; then
  for label in "${labels[@]}"; do snapshot "$label"; done
  exit 0
fi
if [[ "${1:-}" == --only ]]; then
  case "${2:-}" in
    app.dodoplus.helper|app.dodoplus.dns-stub) labels=("$2"); shift 2 ;;
    *) exit 2 ;;
  esac
fi
if [[ $# != 0 && $# != 7 ]]; then exit 2; fi
failed=0
for label in "${labels[@]}"; do
  for attempt in 1 2; do
    (
      set -eE
      stage=start
      trap 'rc=$?; trap - ERR; set +e; echo "$label attempt $attempt: $stage failed ($rc)" >&2; snapshot "$label"; exit "$rc"' ERR
      activate "$label" "$@"
    )
    rc=$?
    if [[ $rc == 0 ]]; then
      echo "$label ready (attempt $attempt)"
      break
    fi
    if [[ $attempt == 2 ]]; then
      failed=1
      log_predicate="process == \"launchd\" AND eventMessage CONTAINS[c] \"$label\""
      log show --last 1m --style compact --info --predicate "$log_predicate" | tail -n 12 >&2
    else
      sleep 0.5
    fi
  done
done
exit "$failed"
