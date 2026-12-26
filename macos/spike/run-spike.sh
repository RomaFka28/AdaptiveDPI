#!/bin/sh
# Build and optionally run the short macOS 27 XNU spike.
# Default: unprivileged compile + --self-test (zero root, zero network changes).
# With --sudo-window: snapshots network baseline, runs sudo spike (~3s), diffs baseline.
set -eu
cd "$(dirname "$0")/../.."

mkdir -p target/mac-spike
BIN="target/mac-spike/xnu_spike"
SDK=$(xcrun --show-sdk-path 2>/dev/null || echo "")
if [ -n "$SDK" ]; then
  clang -arch arm64 -isysroot "$SDK" -Wall -Wextra -Werror -O2 macos/spike/xnu_spike.c -o "$BIN"
else
  clang -arch arm64 -Wall -Wextra -Werror -O2 macos/spike/xnu_spike.c -o "$BIN"
fi

if [ "${1:-}" != "--sudo-window" ]; then
  "$BIN" --self-test
  exit 0
fi

BEFORE="target/mac-spike/before.txt"
AFTER="target/mac-spike/after.txt"
{ ifconfig -lu; route -n get default; scutil --proxy; scutil --dns; systemextensionsctl list; } > "$BEFORE" 2>&1
sudo "$BIN" --run-spike
RC=$?
{ ifconfig -lu; route -n get default; scutil --proxy; scutil --dns; systemextensionsctl list; } > "$AFTER" 2>&1
if diff -u "$BEFORE" "$AFTER"; then
  echo "BASELINE_DRIFT=NONE"
else
  echo "BASELINE_DRIFT=DETECTED"
fi
exit "$RC"
