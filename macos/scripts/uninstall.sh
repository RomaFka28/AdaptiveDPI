#!/bin/sh
# Safe uninstaller for AdaptiveDPI macOS artifacts.
# Dry-run by default; pass --apply to actually delete app/LaunchAgent files.
# User configuration is preserved unless --purge-config is also supplied.
set -eu

APPLY=0
PURGE_CONFIG=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --purge-config) PURGE_CONFIG=1 ;;
    *)
      echo "usage: $0 [--apply] [--purge-config]" >&2
      exit 2
      ;;
  esac
done

if [ -z "${HOME:-}" ]; then
  echo "ERROR: HOME is not set" >&2
  exit 1
fi

APP_BUNDLE="/Applications/AdaptiveDPI.app"
LAUNCH_AGENT="$HOME/Library/LaunchAgents/com.adaptivedpi.mac.plist"
USER_CONFIG_DIR="$HOME/Library/Application Support/AdaptiveDPI"

remove_path() {
  path="$1"
  if [ ! -e "$path" ] && [ ! -L "$path" ]; then
    echo "SKIP (not present): $path"
    return
  fi
  if [ "$APPLY" -eq 1 ]; then
    rm -rf "$path"
    echo "REMOVED: $path"
  else
    echo "DRY-RUN would remove: $path"
  fi
}

echo "=== AdaptiveDPI macOS uninstall (apply=$APPLY, purge_config=$PURGE_CONFIG) ==="
echo "NOTE: System Extension deactivation must be performed via OSSystemExtensionRequest or System Settings if installed."
remove_path "$APP_BUNDLE"
remove_path "$LAUNCH_AGENT"
if [ "$PURGE_CONFIG" -eq 1 ]; then
  remove_path "$USER_CONFIG_DIR"
else
  remove_path "$USER_CONFIG_DIR/pac-rollback.json"
  remove_path "$USER_CONFIG_DIR/tier1.pid"
  remove_path "$USER_CONFIG_DIR/tier1-learned.json"
  echo "PRESERVED user config: $USER_CONFIG_DIR"
fi

HOSTS_FILE="/etc/hosts"
if [ -f "$HOSTS_FILE" ] && grep -q '^# BEGIN AdaptiveDPI$' "$HOSTS_FILE" 2>/dev/null; then
  if [ "$APPLY" -eq 0 ]; then
    echo "DRY-RUN would remove AdaptiveDPI block from $HOSTS_FILE"
  elif [ -w "$HOSTS_FILE" ]; then
    TMP_HOSTS="/etc/.hosts.adpi.tmp.$$"
    awk '
      /^# BEGIN AdaptiveDPI$/ { skip = 1; if (prev_blank) { has_prev = 0; prev_blank = 0 } next }
      /^# END AdaptiveDPI$/ { skip = 0; next }
      skip { next }
      {
        if (has_prev) { print prev }
        prev = $0
        has_prev = 1
        prev_blank = ($0 ~ /^[[:space:]]*$/)
      }
      END { if (has_prev) { print prev } }
    ' "$HOSTS_FILE" > "$TMP_HOSTS" && chmod 0644 "$TMP_HOSTS" && mv "$TMP_HOSTS" "$HOSTS_FILE"
    rm -f "$TMP_HOSTS"
    echo "REMOVED AdaptiveDPI block from $HOSTS_FILE"
  else
    echo "NOTE: run 'sudo /Applications/AdaptiveDPI.app/Contents/MacOS/adpi-macos-packet --clean-hosts' to remove the AdaptiveDPI block from $HOSTS_FILE"
  fi
fi
