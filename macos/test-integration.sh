#!/bin/sh
# Default to offline. Only the explicit L1 mode starts the fixed TCP fixture.
set -eu
cd "$(dirname "$0")/.."
case "$#:${1-}" in
    0:|1:--l1|1:--l1-recovery) ;;
    *) echo 'Usage: sh macos/test-integration.sh [--l1|--l1-recovery]' >&2; exit 2 ;;
esac
python3 -B macos/Tests/test_loopback.py
sh macos/check-offline.sh
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
export CLANG_MODULE_CACHE_PATH="$PWD/target/mac-modules"
export SWIFTPM_MODULECACHE_OVERRIDE="$CLANG_MODULE_CACHE_PATH"
# The external archive isn't a SwiftPM source. Invalidate stale links on content changes.
digest=$(shasum -a 256 macos/.build/rust/libadpi_macos.a | cut -d' ' -f1)
scratch="$PWD/target/bridge-$digest"
run_swift() {
    swift "$@" --package-path macos --scratch-path "$scratch" --cache-path "$PWD/target/swift-cache"
}
run_swift test
run_swift build -c release
bin=$(run_swift build -c release --show-bin-path)
"$bin/FlowLab" --check-policy
if [ "$#" = 1 ]; then
    release_hash=$(shasum -a 256 "$bin/FlowLab" | cut -d' ' -f1)
    if [ "$1" = "--l1-recovery" ]; then
        set -- --recovery
    else
        set --
    fi
    python3 macos/check-loopback.py "$release_hash" "$@"
fi
