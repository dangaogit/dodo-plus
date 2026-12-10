#!/usr/bin/env bash
# Sign + notarize a component .pkg (Developer ID Installer + notarytool).
set -euo pipefail

PKG="${1:-}"
if [[ -z "${PKG}" || ! -f "${PKG}" ]]; then
  echo "usage: $0 path/to/dodo-plus-helper-VERSION.pkg" >&2
  exit 1
fi

IDENTITY="${DODO_INSTALLER_IDENTITY:-}"
PROFILE="${DODO_NOTARY_PROFILE:-}"
if [[ -z "${IDENTITY}" || -z "${PROFILE}" ]]; then
  echo "error: set DODO_INSTALLER_IDENTITY and DODO_NOTARY_PROFILE" >&2
  exit 1
fi

SIGNED="${PKG%.pkg}-signed.pkg"
echo "==> productsign → ${SIGNED}"
productsign --sign "${IDENTITY}" "${PKG}" "${SIGNED}"

echo "==> notarytool submit"
xcrun notarytool submit "${SIGNED}" --keychain-profile "${PROFILE}" --wait
echo "==> stapler"
xcrun stapler staple "${SIGNED}"
xcrun stapler validate "${SIGNED}"
echo "ok: notarized ${SIGNED}"
