#!/usr/bin/env bash
# Sign + notarize DodoPlus.app (Developer ID Application).
set -euo pipefail

APP="${1:-}"
if [[ -z "${APP}" || ! -d "${APP}" ]]; then
  echo "usage: $0 path/to/DodoPlus.app" >&2
  exit 1
fi

IDENTITY="${DODO_SIGN_IDENTITY:-}"
PROFILE="${DODO_NOTARY_PROFILE:-}"
if [[ -z "${IDENTITY}" || -z "${PROFILE}" ]]; then
  echo "error: set DODO_SIGN_IDENTITY and DODO_NOTARY_PROFILE" >&2
  exit 1
fi

echo "==> codesign nested helpers (no --deep)"
for bin in dodo-helper dodo-dns-stub dodo-client; do
  nested="${APP}/Contents/Helpers/${bin}"
  if [[ -x "${nested}" ]]; then
    codesign --force --options runtime --timestamp --sign "${IDENTITY}" "${nested}"
  fi
done
echo "==> codesign app bundle"
codesign --force --options runtime --timestamp --sign "${IDENTITY}" "${APP}"
codesign --verify --deep --strict --verbose=2 "${APP}"

ZIP="${APP%/}.notarize.zip"
rm -f "${ZIP}"
ditto -c -k --keepParent "${APP}" "${ZIP}"

echo "==> notarytool submit"
xcrun notarytool submit "${ZIP}" --keychain-profile "${PROFILE}" --wait
xcrun stapler staple "${APP}"
echo "ok: notarized ${APP}"
