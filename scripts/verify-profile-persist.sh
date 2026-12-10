#!/usr/bin/env bash
# Assert imported profile is restored from ~/.config/dodo-plus after client restart.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATE="${DODO_STATE_DIR:-$HOME/.config/dodo-plus}"
PROFILE="$STATE/client.profile.yaml"
SOCK="${DODO_CONTROL_SOCK:-/tmp/dodo-plus-persist-verify.sock}"
BIN="${DODO_CLIENT_BIN:-$ROOT/target/release/dodo-client}"
[[ -x "$BIN" ]] || BIN="$ROOT/target/debug/dodo-client"

if [[ ! -f "$PROFILE" ]]; then
  echo "SKIP: no persisted profile at $PROFILE (import once in App first)" >&2
  exit 0
fi
if [[ ! -x "$BIN" ]]; then
  echo "error: build dodo-client first" >&2
  exit 1
fi

rm -f "$SOCK"
"$BIN" --control-sock "$SOCK" --replace --no-helper --dns-stub 127.0.0.1:15999 >/tmp/dodo-persist-verify.log 2>&1 &
PID=$!
cleanup() { kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -f "$SOCK"; }
trap cleanup EXIT
for i in $(seq 1 50); do
  [[ -S "$SOCK" ]] && break
  sleep 0.1
done
[[ -S "$SOCK" ]] || { echo "client sock missing"; cat /tmp/dodo-persist-verify.log; exit 1; }

resp=$(echo '{"id":"1","op":"get_profile"}' | nc -U "$SOCK" -w 2)
echo "$resp" | python3 -c "
import sys,json
d=json.load(sys.stdin)
assert d.get('op')=='profile_yaml', d
assert 'remote:' in d.get('yaml',''), d
print('ok: profile restored from disk, yaml_len=', len(d['yaml']))
"
