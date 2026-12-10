# shellcheck shell=bash
# Source from repo scripts. Sets:
#   DODO_GIT_SHA DODO_GIT_SHA_SHORT DODO_GIT_DIRTY DODO_VERSION
#
# Override: export DODO_GIT_SHA / DODO_GIT_DIRTY before sourcing.

dodo_load_git_version() {
  local root="${DODO_REPO_ROOT:-}"
  if [[ -z "${root}" ]]; then
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  fi
  if [[ -z "${DODO_GIT_SHA:-}" ]]; then
    if command -v git >/dev/null 2>&1 \
      && git -C "${root}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
      DODO_GIT_SHA="$(git -C "${root}" rev-parse HEAD)"
    else
      DODO_GIT_SHA="unknown"
    fi
  fi
  if [[ "${DODO_GIT_SHA}" == "unknown" || ${#DODO_GIT_SHA} -lt 12 ]]; then
    DODO_GIT_SHA_SHORT="${DODO_GIT_SHA}"
  else
    DODO_GIT_SHA_SHORT="${DODO_GIT_SHA:0:12}"
  fi
  if [[ -z "${DODO_GIT_DIRTY:-}" ]]; then
    if command -v git >/dev/null 2>&1 \
      && git -C "${root}" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
      && [[ -n "$(git -C "${root}" status --porcelain)" ]]; then
      DODO_GIT_DIRTY=1
    else
      DODO_GIT_DIRTY=0
    fi
  fi
  if [[ "${DODO_GIT_DIRTY}" == "1" && "${DODO_GIT_SHA_SHORT}" != "unknown" ]]; then
    DODO_VERSION="${DODO_GIT_SHA_SHORT}-dirty"
  else
    DODO_VERSION="${DODO_GIT_SHA_SHORT}"
  fi
  export DODO_GIT_SHA DODO_GIT_SHA_SHORT DODO_GIT_DIRTY DODO_VERSION
}
