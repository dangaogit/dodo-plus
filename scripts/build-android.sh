#!/usr/bin/env bash
# Android 16 / DroiTong. Host binding generation needs no SDK or NDK.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
main="$root/android/app/src/main"
out="$main/java"
jni="$main/jniLibs"
targets=arm64-v8a,x86_64
profile=release
bindings_only=false
stage_only=false
require_geoip=false
apk=false
usage() {
    echo "Usage: $0 [--release|--debug] [--targets arm64-v8a,x86_64] [--bindings-only|--stage-geoip|--apk] [--require-geoip] [--out-dir DIR] [--verify-align]"
}
fail() { echo "$*" >&2; exit 1; }
while (($#)); do
    case $1 in
        --release) profile=release ;;
        --debug) profile=debug ;;
        --targets) targets=${2:?missing ABI list}; shift ;;
        --bindings-only) bindings_only=true ;;
        --stage-geoip) stage_only=true ;;
        --require-geoip) require_geoip=true ;;
        --apk) apk=true ;;
        --out-dir) out=${2:?missing bindings directory}; shift ;;
        --verify-align) ;; # Mandatory on every NDK build.
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "Unknown option $1" ;;
    esac
    shift
done
[[ $out = /* ]] || out="$PWD/$out"
if $apk; then
    if $bindings_only || $stage_only || [[ $out != "$main/java" ]]; then
        fail "--apk requires a full build with the default bindings directory"
    fi
    [[ $targets == arm64-v8a,x86_64 || $targets == x86_64,arm64-v8a ]] || fail "--apk requires both ABIs"
fi
stage_geoip() {
    local db="$main/assets/GeoLite2-Country.mmdb" src
    [[ ! -s $db ]] || return 0
    for src in "${DODO_GEOIP_DB:-}" "$HOME/.config/dodo-plus/GeoLite2-Country.mmdb"; do
        if [[ -f $src && -s $src ]]; then
            mkdir -p "$main/assets"
            cp "$src" "$db"
            echo "Staged $db"
            return
        fi
    done
    echo "GeoIP database missing. Set DODO_GEOIP_DB or install ~/.config/dodo-plus/GeoLite2-Country.mmdb." >&2
    if $require_geoip; then exit 1; fi
}
if $stage_only; then
    if $bindings_only; then fail "Choose --stage-geoip or --bindings-only"; fi
    stage_geoip
    exit 0
fi
if ! $bindings_only || $require_geoip; then stage_geoip; fi

cd "$root"
target_dir=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')
verify_alignment() {
    local so=$1
    "$bin/llvm-readelf" -l -W "$so" | awk '
        $1 == "LOAD" { count++; if (tolower($NF) != "0x4000") bad=1 }
        END { exit (!count || bad) }
    ' || fail "Expected 0x4000 alignment on every LOAD segment of $so"
    echo "Verified 16 KB alignment: $so"
}
build_abi() (
    local abi=$1 triple key cargo_key cargo_profile=dev
    case $abi in
        arm64-v8a) triple=aarch64-linux-android ;;
        x86_64) triple=x86_64-linux-android ;;
        *) fail "Unsupported ABI: $abi" ;;
    esac
    key=${triple//-/_}
    cargo_key=$(echo "$key" | tr '[:lower:]' '[:upper:]')
    [[ $profile != release ]] || cargo_profile=release
    unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
    export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME" ANDROID_NDK="$ANDROID_NDK_HOME"
    export ANDROID_ABI="$abi" ANDROID_PLATFORM=android-36
    export CMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake"
    export "CMAKE_TOOLCHAIN_FILE_$key=$root/crates/dodo-mobile/android.toolchain.cmake"
    export "CC_$key=$bin/clang" "CXX_$key=$bin/clang++" "AR_$key=$bin/llvm-ar"
    export "CFLAGS_$key=--target=${triple}36" "CXXFLAGS_$key=--target=${triple}36"
    export "CARGO_TARGET_${cargo_key}_LINKER=$bin/clang"

    # r27–r29 have no API 36 stub directory. Keep Clang targeting 36
    # and use the latest available startup objects and system libraries.
    local syslib="${bin%/bin}/sysroot/usr/lib/$triple"
    local flags=("-Clink-arg=--target=${triple}36" "-Clink-arg=-Wl,-z,max-page-size=16384")
    if [[ ! -d $syslib/36 ]]; then
        [[ -d $syslib/35 ]] || fail "Install Android NDK r27 or newer"
        flags+=("-Clink-arg=-B$syslib/35" "-Clink-arg=-L$syslib/35")
    fi
    echo "Building $abi with $ANDROID_PLATFORM using $ANDROID_NDK_HOME"
    local IFS=$'\x1f'
    export CARGO_ENCODED_RUSTFLAGS="${flags[*]}"
    cargo build --locked -p dodo-mobile --lib --target "$triple" --profile "$cargo_profile"
    mkdir -p "$jni/$abi"
    cp "$target_dir/$triple/$profile/libdodo_mobile.so" "$jni/$abi/"
    verify_alignment "$jni/$abi/libdodo_mobile.so"
)
if ! $bindings_only; then
    for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
        [[ -d $sdk ]] || continue
        export ANDROID_HOME="$sdk"
        break
    done
    if [[ -z ${ANDROID_NDK_HOME:-} && -n ${ANDROID_HOME:-} ]]; then
        for ndk in "$ANDROID_HOME"/ndk/*; do
            [[ -d "$ndk/toolchains/llvm" ]] && export ANDROID_NDK_HOME="$ndk"
        done
    fi
    [[ -n ${ANDROID_NDK_HOME:-} ]] || fail "Set ANDROID_NDK_HOME to an Android NDK"
    bins=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
    bin=${bins[0]}
    [[ -x $bin/llvm-readelf ]] || fail "Missing NDK llvm-readelf"
    [[ -n $targets ]] || fail "Missing ABI list"
    IFS=, read -r -a abis <<< "$targets"
    for abi in "${abis[@]}"; do build_abi "$abi"; done
fi

case $(uname -s) in
    Darwin) ext=dylib ;;
    Linux) ext=so ;;
    *) fail "Host bindings require macOS or Linux" ;;
esac
# Only the host library supplies binding metadata.
cargo build --locked -p dodo-mobile --lib
cargo run --locked -p dodo-mobile --bin uniffi-bindgen -- generate --library "$target_dir/debug/libdodo_mobile.$ext" \
    --language kotlin --out-dir "$out" --no-format
kt="$out/app/dodoplus/ffi/dodo_mobile.kt"
grep -q 'class MobileEngine' "$kt" && grep -q 'interface MobileTunProvider' "$kt" || fail "Missing Kotlin bindings in $kt"
# Older preview clients implement MobileEngineInterface without a VPN.
# Only default the interface declaration. MobileEngine keeps its native override.
preview="$main/java/app/dodoplus/data/core/PreviewFakeMobileCoreClient.kt"
if [[ -f $preview ]] && ! grep -q 'fun reestablishTun(' "$preview"; then
    python3 - "$kt" <<'PYTHON'
from pathlib import Path
import sys

kt = Path(sys.argv[1])
source = kt.read_text()
declaration = "    fun `reestablishTun`(): MobileStatusSnapshot\n"
if source.count(declaration) != 1 or "override fun `reestablishTun`()" not in source:
    sys.exit("Unexpected UniFFI reestablishTun signature")
kt.write_text(source.replace(declaration, "    fun reestablishTun(): MobileStatusSnapshot = getStatus()\n"))
PYTHON
fi
echo "Generated $kt"

if ! $apk; then exit 0; fi
[[ -n ${ANDROID_HOME:-} ]] || fail "Set ANDROID_HOME to the Android SDK"
task=assembleRelease
[[ $profile != debug ]] || task=assembleDebug
./android/gradlew -p android "$task"

apk_dir="$root/android/app/build/outputs/apk/$profile"
filename=$(python3 -c 'import json,sys; [apk] = json.load(open(sys.argv[1]))["elements"]; print(apk["outputFile"])' "$apk_dir/output-metadata.json")
package="$apk_dir/$filename"
[[ -f $package ]] || fail "Missing Gradle APK: $package"
zipalign=
apksigner=
for tools in "$ANDROID_HOME"/build-tools/*; do
    [[ ! -x $tools/zipalign ]] || zipalign="$tools/zipalign"
    [[ ! -x $tools/apksigner ]] || apksigner="$tools/apksigner"
done
if [[ $filename == *-unsigned.apk ]]; then
    [[ -n $apksigner ]] || fail "Install Android SDK Build Tools to sign the unsigned APK"
    # Keep local test signing separate from production signing configured in Gradle.
    keystore="${ANDROID_USER_HOME:-$HOME/.android}/debug.keystore"
    echo "Unsigned Gradle output. Signing with a local debug key for testing only." >&2
    if [[ ! -f $keystore ]]; then
        mkdir -p "$(dirname "$keystore")"
        keytool -genkeypair -keystore "$keystore" -storepass android -keypass android \
            -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
            -dname "CN=Android Debug,O=Android,C=US"
    fi
    signed="$target_dir/dodo-plus-android-$profile.apk"
    "$apksigner" sign --ks "$keystore" --ks-key-alias androiddebugkey --ks-pass pass:android \
        --key-pass pass:android --out "$signed" "$package"
    package=$signed
fi
if [[ -n $zipalign ]]; then "$zipalign" -c -P 16 4 "$package"; fi
if [[ -n $apksigner ]]; then "$apksigner" verify "$package"; fi
dest="$root/dist/dodo-plus-android-$profile.apk"
mkdir -p "$root/dist"
cp "$package" "$dest"
echo "APK SHA-256:"
shasum -a 256 "$dest"
