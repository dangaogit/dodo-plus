#!/usr/bin/env bash
# Assert live-throughput path: control counters → dodo-ui state delta → live rates.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
SOCK="${DODO_CONTROL_SOCK:-/tmp/dodo-plus-client.sock}"

echo "==> dodo-ui state handler must consume bytes_up / bytes_down from ControlResponse::Status"
rg -q 'bytes_up' crates/dodo-ui/src/state.rs
rg -q 'bytes_down' crates/dodo-ui/src/state.rs
echo "ok: dodo-ui consumes bytes_up / bytes_down"

if [[ ! -S "$SOCK" ]]; then
  echo "SKIP live sock check: no control sock at $SOCK (start dodo-client first)"
  echo "PASS: verify-throughput-stats (static check only)"
  exit 0
fi

echo "==> Control sock: counters present and can move while connected"
TMP_DIR="$(mktemp -d /tmp/dodo-throughput-XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT
ST1="$TMP_DIR/st1.json"
ST2="$TMP_DIR/st2.json"
echo '{"id":"t1","op":"get_status"}' | nc -U "$SOCK" -w 2 >"$ST1"
sleep 1.1
echo '{"id":"t2","op":"get_status"}' | nc -U "$SOCK" -w 2 >"$ST2"
python3 - "$ST1" "$ST2" <<'PY'
import json, sys
s1 = json.load(open(sys.argv[1]))
s2 = json.load(open(sys.argv[2]))
assert s1.get("op") == "status" and s2.get("op") == "status", (s1, s2)
for k in ("bytes_up", "bytes_down"):
    assert k in s1 and isinstance(s1[k], int), f"missing/bad {k}: {s1}"
    assert k in s2 and isinstance(s2[k], int), f"missing/bad {k}: {s2}"
print("ok: counters present", s2["bytes_up"], s2["bytes_down"], "connected=", s2.get("connected"))
if s2.get("connected"):
    du = s2["bytes_up"] - s1["bytes_up"]
    dd = s2["bytes_down"] - s1["bytes_down"]
    if du == 0 and dd == 0:
        print("note: counters flat over 1.1s (idle tunnel OK); presence already asserted")
    else:
        ul = max(0, du / 1024)
        dl = max(0, dd / 1024)
        print(f"ok: deltas up={du} down={dd} → UI-rate UL={ul:.1f} DL={dl:.1f} KB/s")
PY

echo "PASS: verify-throughput-stats"
