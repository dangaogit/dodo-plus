# shellcheck shell=bash
# Source from repo scripts. Builds dodo-plus / dodo-client / dodo-helper / dodo-dns-stub
# as universal Mach-O binaries (arm64 + x86_64) for Intel + Apple Silicon Macs.
#
# Sets / uses:
#   ROOT                  repo root (required)
#   dodo_build_macos_universal_bins [debug|release]
#   dodo_require_universal <mach-o>
# Output:
#   ${ROOT}/target/universal-apple-darwin/<cfg>/{dodo-plus,dodo-client,dodo-helper,dodo-dns-stub}

dodo_require_universal() {
  local bin="${1:-}"
  if [[ -z "${bin}" || ! -f "${bin}" ]]; then
    echo "error: missing Mach-O: ${bin:-<empty>}" >&2
    return 1
  fi
  local info
  info="$(lipo -info "${bin}" 2>/dev/null || true)"
  if echo "${info}" | grep -q 'x86_64' && echo "${info}" | grep -qE 'arm64|aarch64'; then
    return 0
  fi
  echo "error: ${bin} is not universal (need arm64 + x86_64): ${info}" >&2
  return 1
}

dodo_build_macos_universal_bins() {
  local cfg="${1:-release}"
  local arm="aarch64-apple-darwin"
  local x86="x86_64-apple-darwin"
  local profile="release"
  local cargo_args=()
  if [[ "${cfg}" != "release" ]]; then
    profile="debug"
  else
    cargo_args+=(--release)
  fi

  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: universal Mach-O build is macOS-only" >&2
    return 1
  fi
  if ! command -v rustup >/dev/null 2>&1; then
    echo "error: rustup is required to add ${x86}" >&2
    return 1
  fi

  echo "==> rustup target add ${arm} ${x86}"
  rustup target add "${arm}" "${x86}"

  echo "==> cargo build ${cfg} --target ${arm} (ui/client/helper/dns-stub)"
  cargo build -q "${cargo_args[@]}" --target "${arm}" \
    -p dodo-ui -p dodo-client -p dodo-helper -p dodo-dns-stub
  echo "==> cargo build ${cfg} --target ${x86} (ui/client/helper/dns-stub)"
  cargo build -q "${cargo_args[@]}" --target "${x86}" \
    -p dodo-ui -p dodo-client -p dodo-helper -p dodo-dns-stub

  local out="${ROOT}/target/universal-apple-darwin/${profile}"
  mkdir -p "${out}"
  local name
  for name in dodo-plus dodo-client dodo-helper dodo-dns-stub; do
    lipo -create \
      "${ROOT}/target/${arm}/${profile}/${name}" \
      "${ROOT}/target/${x86}/${profile}/${name}" \
      -output "${out}/${name}"
    chmod 0755 "${out}/${name}"
    dodo_require_universal "${out}/${name}"
  done
  echo "ok: universal bins → ${out}"
}
