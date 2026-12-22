#!/usr/bin/env bash
# Android 16 / DroiTong. Host binding generation needs only Rust.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/android/app/src/main/java"
jni="$root/android/app/src/main/jniLibs"
targets=arm64-v8a,x86_64
profile=release
bindings_only=false
usage() {
    echo "Usage: $0 [--release|--debug] [--targets arm64-v8a,x86_64] [--bindings-only] [--out-dir DIR] [--verify-align]"
}
fail() { echo "$*" >&2; exit 1; }
while (($#)); do
    case $1 in
        --release) profile=release ;;
        --debug) profile=dev ;;
        --targets) targets=${2:?missing ABI list}; shift ;;
        --bindings-only) bindings_only=true ;;
        --out-dir) out=${2:?missing bindings directory}; shift ;;
        --verify-align) ;; # Mandatory on every NDK build.
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "Unknown option $1" ;;
    esac
    shift
done
[[ $out = /* ]] || out="$PWD/$out"
cd "$root"
verify_alignment() {
    local so=$1
    "$readelf" -l -W "$so" | awk '
        $1 == "LOAD" { count++; if (tolower($NF) != "0x4000") bad=1 }
        END { exit (!count || bad) }
    ' || fail "Expected 0x4000 alignment on every LOAD segment of $so"
    echo "Verified 16 KB alignment: $so"
}
if ! $bindings_only; then
    IFS=, read -r -a abis <<< "$targets"
    args=()
    for abi in "${abis[@]}"; do
        case "$abi" in
            arm64-v8a|x86_64) args+=(-t "$abi") ;;
            *) fail "Unsupported ABI: $abi" ;;
        esac
    done
    if [[ -z ${ANDROID_NDK_HOME:-} ]]; then
        for sdk in "${ANDROID_HOME:-}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
            [[ -n $sdk ]] || continue
            for ndk in "$sdk"/ndk/*; do
                [[ -d "$ndk/toolchains/llvm" ]] && export ANDROID_NDK_HOME="$ndk"
            done
            [[ -z ${ANDROID_NDK_HOME:-} ]] || break
        done
    fi
    [[ -n ${ANDROID_NDK_HOME:-} ]] || fail "Set ANDROID_NDK_HOME to an NDK supporting API 36"
    readers=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-readelf)
    readelf=${readers[0]}
    [[ -x $readelf ]] || fail "Missing NDK llvm-readelf"
    command -v cargo-ndk >/dev/null || fail "Install cargo-ndk"
    # RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS override target-specific flags.
    (
        unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
        export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
        export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
        cargo ndk --platform 36 "${args[@]}" -o "$jni" build --locked -p dodo-mobile --lib --profile "$profile"
    )
    for abi in "${abis[@]}"; do
        verify_alignment "$jni/$abi/libdodo_mobile.so"
    done
fi

case $(uname -s) in
    Darwin) ext=dylib ;;
    Linux) ext=so ;;
    *) fail "Host bindings require macOS or Linux" ;;
esac
# The host library is used only for metadata. The selected profile applies to the APK libraries.
cargo build --locked -p dodo-mobile --lib
target_dir=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')
cargo run -p dodo-mobile --bin uniffi-bindgen -- generate --library "$target_dir/debug/libdodo_mobile.$ext" \
    --language kotlin --out-dir "$out" --no-format
kt="$out/app/dodoplus/ffi/dodo_mobile.kt"
grep -q 'class MobileEngine' "$kt" && grep -q 'interface MobileTunProvider' "$kt" || fail "Missing Kotlin bindings in $kt"
echo "Generated $kt"
