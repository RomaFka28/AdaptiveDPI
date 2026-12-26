#!/bin/sh
# One-line installer/updater for AdaptiveDPI on macOS (Apple Silicon, macOS 14.0+).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/macos/scripts/install.sh | sh
#   sh macos/scripts/install.sh [--version v1.1.4] [--dry-run] [--help]
set -eu

REPO="RomaFka28/AdaptiveDPI"
ASSET_NAME="AdaptiveDPI-macOS-arm64.zip"
CHECKSUM_NAME="AdaptiveDPI-macOS-SHA256SUMS.txt"
FALLBACK_CHECKSUM_NAME="SHA256SUMS.txt"
APP_NAME="AdaptiveDPI.app"
DEST_DIR="/Applications"
DEST_APP="${DEST_DIR}/${APP_NAME}"
DRY_RUN=0
REQ_VERSION=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --version)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --version requires a tag argument (e.g. v1.1.4)" >&2
        exit 2
      fi
      REQ_VERSION="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
AdaptiveDPI macOS installer (Apple Silicon, macOS 14.0+)

Usage:
  install.sh [--version <tag>] [--dry-run] [--help]

Options:
  --version <tag>  Install a specific release tag (e.g. v1.1.4)
  --dry-run        Resolve release URLs and print actions without modifying /Applications
  --help           Show this help message
EOF
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [ "$OS_NAME" != "Darwin" ] || [ "$ARCH_NAME" != "arm64" ]; then
  echo "ERROR: AdaptiveDPI for macOS supports Apple Silicon (Darwin arm64) only; detected ${OS_NAME} ${ARCH_NAME}." >&2
  exit 1
fi

for cmd in curl shasum ditto python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool not found: $cmd" >&2
    exit 1
  fi
done

if [ -n "$REQ_VERSION" ]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/tags/${REQ_VERSION}"
else
  API_URL="https://api.github.com/repos/${REPO}/releases"
fi

echo "Searching GitHub Releases for ${REPO}..."
RELEASE_JSON="$(curl -fsSL -H "Accept: application/vnd.github+json" "$API_URL" 2>/dev/null || true)"
if [ -z "$RELEASE_JSON" ]; then
  echo "ERROR: failed to query GitHub Releases API (${API_URL})." >&2
  exit 1
fi

RESOLVED="$(printf '%s' "$RELEASE_JSON" | python3 -c '
import json, sys
asset_name = sys.argv[1]
checksum_name = sys.argv[2]
fallback_checksum_name = sys.argv[3]
data = json.load(sys.stdin)
releases = [data] if isinstance(data, dict) else data
for rel in releases:
    if not isinstance(rel, dict) or rel.get("draft"):
        continue
    assets = {a.get("name"): a.get("browser_download_url") for a in rel.get("assets", []) if isinstance(a, dict)}
    chosen_sum = checksum_name if checksum_name in assets else (fallback_checksum_name if fallback_checksum_name in assets else None)
    if asset_name in assets and chosen_sum:
        print(rel.get("tag_name", ""))
        print(assets[asset_name])
        print(assets[chosen_sum])
        print(chosen_sum)
        sys.exit(0)
sys.exit(1)
' "$ASSET_NAME" "$CHECKSUM_NAME" "$FALLBACK_CHECKSUM_NAME" 2>/dev/null || true)"

if [ -z "$RESOLVED" ]; then
  cat >&2 <<EOF
No published macOS release with ${ASSET_NAME} and ${CHECKSUM_NAME} was found yet.
You can build and install from source:
  git clone https://github.com/${REPO}.git
  cd AdaptiveDPI
  sh macos/scripts/build-app.sh
  cp -R target/mac-app/${APP_NAME} ${DEST_DIR}/
  xattr -cr ${DEST_APP}
EOF
  exit 1
fi

TAG_NAME="$(printf '%s\n' "$RESOLVED" | sed -n '1p')"
ZIP_URL="$(printf '%s\n' "$RESOLVED" | sed -n '2p')"
SUM_URL="$(printf '%s\n' "$RESOLVED" | sed -n '3p')"
SUM_FILE="$(printf '%s\n' "$RESOLVED" | sed -n '4p')"

echo "Found release: ${TAG_NAME}"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "DRY-RUN would download: ${ZIP_URL}"
  echo "DRY-RUN would verify with: ${SUM_URL}"
  echo "DRY-RUN would install to: ${DEST_APP}"
  echo "DRY-RUN would preserve: ${HOME}/Library/Application Support/AdaptiveDPI"
  echo "DRY-RUN would clear quarantine: xattr -cr ${DEST_APP}"
  exit 0
fi

TMPDIR_INSTALL="$(mktemp -d "${TMPDIR:-/tmp}/adaptivedpi-install.XXXXXX")"
trap 'rm -rf "$TMPDIR_INSTALL"' EXIT

echo "Downloading ${ASSET_NAME} and ${SUM_FILE}..."
curl -fsSL -o "${TMPDIR_INSTALL}/${ASSET_NAME}" "$ZIP_URL"
curl -fsSL -o "${TMPDIR_INSTALL}/${SUM_FILE}" "$SUM_URL"

echo "Verifying SHA-256 checksum..."
(cd "$TMPDIR_INSTALL" && shasum -a 256 -c "$SUM_FILE")

echo "Extracting ${ASSET_NAME}..."
EXTRACT_DIR="${TMPDIR_INSTALL}/extract"
mkdir -p "$EXTRACT_DIR"
ditto -x -k "${TMPDIR_INSTALL}/${ASSET_NAME}" "$EXTRACT_DIR"

EXTRACTED_APP="${EXTRACT_DIR}/${APP_NAME}"
if [ ! -d "$EXTRACTED_APP" ]; then
  echo "ERROR: ${APP_NAME} not found inside ${ASSET_NAME}" >&2
  exit 1
fi

echo "Stopping running AdaptiveDPI (if any)..."
pkill -x AdaptiveDPIApp 2>/dev/null || true
sleep 1

echo "Installing to ${DEST_APP} (user config in ~/Library/Application Support/AdaptiveDPI is preserved)..."
if [ -w "$DEST_DIR" ]; then
  rm -rf "$DEST_APP"
  ditto "$EXTRACTED_APP" "$DEST_APP"
  xattr -cr "$DEST_APP"
else
  echo "${DEST_DIR} requires administrator privileges; invoking sudo..."
  sudo rm -rf "$DEST_APP"
  sudo ditto "$EXTRACTED_APP" "$DEST_APP"
  sudo xattr -cr "$DEST_APP"
fi

echo ""
echo "AdaptiveDPI ${TAG_NAME} installed successfully to ${DEST_APP}."
echo "Launch with: open ${DEST_APP}"
