#!/bin/sh
# Assemble an unsigned local AdaptiveDPI.app bundle for testing on arm64 macOS 14.0+.
# Does NOT sign, notarize, activate System Extensions, or build a release DMG.
set -eu
cd "$(dirname "$0")/../.."

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"
export CLANG_MODULE_CACHE_PATH="$PWD/target/mac-modules"
export SWIFTPM_MODULECACHE_OVERRIDE="$CLANG_MODULE_CACHE_PATH"

if [ ! -f macos/.build/rust/libadpi_macos.a ]; then
  sh macos/check-offline.sh
fi

swift build --disable-sandbox --package-path macos --scratch-path target/mac-swift -c release --product AdaptiveDPIApp

BIN="target/mac-swift/release/AdaptiveDPIApp"
APP="target/mac-app/AdaptiveDPI.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/AdaptiveDPIApp"
chmod +x "$APP/Contents/MacOS/AdaptiveDPIApp"
cp "config/domains.toml" "$APP/Contents/Resources/domains.toml"
if [ -f "target/mac-packet-offline/aarch64-apple-darwin/release/adpi-macos-packet" ]; then
  cp "target/mac-packet-offline/aarch64-apple-darwin/release/adpi-macos-packet" "$APP/Contents/MacOS/adpi-macos-packet"
  chmod +x "$APP/Contents/MacOS/adpi-macos-packet"
fi

if [ -f "docs/assets/logo.png" ]; then
  ICONSET="target/mac-app/AppIcon.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"
  sips -z 16 16 "docs/assets/logo.png" --out "$ICONSET/icon_16x16.png" >/dev/null
  sips -z 32 32 "docs/assets/logo.png" --out "$ICONSET/icon_16x16@2x.png" >/dev/null
  sips -z 32 32 "docs/assets/logo.png" --out "$ICONSET/icon_32x32.png" >/dev/null
  sips -z 64 64 "docs/assets/logo.png" --out "$ICONSET/icon_32x32@2x.png" >/dev/null
  sips -z 128 128 "docs/assets/logo.png" --out "$ICONSET/icon_128x128.png" >/dev/null
  sips -z 256 256 "docs/assets/logo.png" --out "$ICONSET/icon_128x128@2x.png" >/dev/null
  sips -z 256 256 "docs/assets/logo.png" --out "$ICONSET/icon_256x256.png" >/dev/null
  sips -z 512 512 "docs/assets/logo.png" --out "$ICONSET/icon_256x256@2x.png" >/dev/null
  sips -z 512 512 "docs/assets/logo.png" --out "$ICONSET/icon_512x512.png" >/dev/null
  sips -z 1024 1024 "docs/assets/logo.png" --out "$ICONSET/icon_512x512@2x.png" >/dev/null
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
  rm -rf "$ICONSET"
fi

touch "target/mac-app/.metadata_never_index"

BUILD_STAMP="$(date +%m%d-%H%M)"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>AdaptiveDPIApp</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.adaptivedpi.mac</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>AdaptiveDPI</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.1.4</string>
  <key>CFBundleVersion</key>
  <string>__BUILD_STAMP__</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST
sed -i '' "s/__BUILD_STAMP__/${BUILD_STAMP}/g" "$APP/Contents/Info.plist"

echo "Built unsigned local bundle: $APP"
echo "NOTE: Network Extension signing/notarization/DMG are BLOCKED until an Apple Developer Team & profile are configured."
