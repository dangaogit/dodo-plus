#!/bin/bash
# Clear Gatekeeper quarantine so an unsigned / ad-hoc DodoPlus.app can open
# after DingTalk / browser download (Intel + Apple Silicon).
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"

clear_quarantine() {
  local p="$1"
  if [[ -e "${p}" ]]; then
    xattr -dr com.apple.quarantine "${p}" 2>/dev/null || true
    xattr -cr "${p}" 2>/dev/null || true
    echo "cleared quarantine: ${p}"
  fi
}

clear_quarantine "${DIR}/DodoPlus.app"
clear_quarantine "/Applications/DodoPlus.app"

if [[ -d "/Applications/DodoPlus.app" ]]; then
  open "/Applications/DodoPlus.app"
elif [[ -d "${DIR}/DodoPlus.app" ]]; then
  open "${DIR}/DodoPlus.app"
else
  echo "未找到 DodoPlus.app。请先把 App 拖到「应用程序」，再双击本脚本。"
  read -r _
fi
