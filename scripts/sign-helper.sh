#!/usr/bin/env bash
# Sign dodo-helper with Developer ID Application (requires DODO_SIGN_IDENTITY).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

IDENTITY="${DODO_SIGN_IDENTITY:-}"
BIN="${DODO_HELPER_BIN:-${ROOT}/target/release/dodo-helper}"

if [[ -z "${IDENTITY}" ]]; then
  echo "error: set DODO_SIGN_IDENTITY='Developer ID Application: …'" >&2
  exit 1
fi

if [[ ! -x "${BIN}" ]]; then
  cargo build -q --release -p dodo-helper
fi

echo "==> codesign ${BIN}"
codesign --force --options runtime --timestamp --sign "${IDENTITY}" "${BIN}"
codesign --verify --verbose=2 "${BIN}"
echo "ok: signed ${BIN}"
