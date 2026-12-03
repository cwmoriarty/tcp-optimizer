#!/usr/bin/env bash
# Assemble and sign a standalone native `dist/TCP Optimizer.app` bundle (and
# optional `.dmg` disk image when `--dmg` is passed) without Xcode or py2app.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

CREATE_DMG=0
for arg in "$@"; do
  case "$arg" in
    --dmg) CREATE_DMG=1 ;;
    *)
      echo "Usage: $0 [--dmg]" >&2
      exit 2
      ;;
  esac
done

APP_NAME="TCP Optimizer"
EXEC_NAME="TCPOptimizer"
BUNDLE_ID="com.cwmoriarty.tcpoptimizer"
VERSION=$(python3 -c 'import tcp_optimizer; print(tcp_optimizer.APP_VERSION)')
BUILD_NUMBER=${BUILD_NUMBER:-1}
MACOS_MIN_VERSION=${MACOS_MIN_VERSION:-12.0}
APP_IDENTITY=${APP_IDENTITY:-}
MENU_BAR_ONLY=${MENU_BAR_APP:-0}

DIST_DIR="$ROOT/dist"
BUILD_TMP=$(mktemp -d "${TMPDIR:-/tmp}/tcpopt-build.XXXXXX")
trap 'rm -rf "$BUILD_TMP"' EXIT

APP_BUNDLE="$DIST_DIR/${APP_NAME}.app"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources/app"

# 1. Extract and compile the native Cocoa WKWebView + NSStatusItem host
python3 -c 'import ui; print(ui.MACOS_HOST_SWIFT)' > "$BUILD_TMP/host.swift"

ARCH_LIST=( ${ARCHES:-} )
if [[ ${#ARCH_LIST[@]} -eq 0 ]]; then
  ARCH_LIST=("$(uname -m)")
fi

COMPILED_BINS=()
for arch in "${ARCH_LIST[@]}"; do
  out_bin="$BUILD_TMP/${EXEC_NAME}-${arch}"
  /usr/bin/swiftc -O \
    -target "${arch}-apple-macos${MACOS_MIN_VERSION}" \
    -framework Cocoa \
    -framework WebKit \
    "$BUILD_TMP/host.swift" \
    -o "$out_bin"
  COMPILED_BINS+=("$out_bin")
done

if [[ ${#COMPILED_BINS[@]} -gt 1 ]]; then
  lipo -create "${COMPILED_BINS[@]}" -output "$APP_BUNDLE/Contents/MacOS/$EXEC_NAME"
else
  cp "${COMPILED_BINS[0]}" "$APP_BUNDLE/Contents/MacOS/$EXEC_NAME"
fi
chmod 755 "$APP_BUNDLE/Contents/MacOS/$EXEC_NAME"

ACTUAL_ARCHS=$(lipo -archs "$APP_BUNDLE/Contents/MacOS/$EXEC_NAME")
for arch in "${ARCH_LIST[@]}"; do
  if [[ "$ACTUAL_ARCHS" != *"$arch"* ]]; then
    echo "ERROR: Missing expected arch $arch in binary (have: $ACTUAL_ARCHS)" >&2
    exit 1
  fi
done

# 2. Bundle Python engine & UI modules
cp "$ROOT/tcp_optimizer.py" "$ROOT/diagnostics.py" "$ROOT/ui.py" "$APP_BUNDLE/Contents/Resources/app/"
if [[ -f "$ROOT/LICENSE" ]]; then
  cp "$ROOT/LICENSE" "$APP_BUNDLE/Contents/Resources/"
fi

# 3. Generate Icon.icns
ICONSET_DIR="$BUILD_TMP/Icon.iconset"
swift "$ROOT/scripts/generate_icon.swift" "$ICONSET_DIR"
iconutil --convert icns --output "$APP_BUNDLE/Contents/Resources/Icon.icns" "$ICONSET_DIR"

# 4. Write Info.plist
LSUI_TAG="false"
if [[ "$MENU_BAR_ONLY" == "1" ]]; then
  LSUI_TAG="true"
fi
BUILD_TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
GIT_COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo "local")

cat > "$APP_BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>${APP_NAME}</string>
    <key>CFBundleDisplayName</key><string>${APP_NAME}</string>
    <key>CFBundleIdentifier</key><string>${BUNDLE_ID}</string>
    <key>CFBundleExecutable</key><string>${EXEC_NAME}</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>${VERSION}</string>
    <key>CFBundleVersion</key><string>${BUILD_NUMBER}</string>
    <key>LSMinimumSystemVersion</key><string>${MACOS_MIN_VERSION}</string>
    <key>LSUIElement</key><${LSUI_TAG}/>
    <key>NSHighResolutionCapable</key><true/>
    <key>CFBundleIconFile</key><string>Icon</string>
    <key>NSLocationUsageDescription</key><string>TCP Optimizer uses Location Services only when macOS requires it to display the active Wi-Fi network name (SSID) in Diagnostics.</string>
    <key>NSLocationWhenInUseUsageDescription</key><string>TCP Optimizer uses Location Services only when macOS requires it to display the active Wi-Fi network name (SSID) in Diagnostics.</string>
    <key>BuildTimestamp</key><string>${BUILD_TIMESTAMP}</string>
    <key>GitCommit</key><string>${GIT_COMMIT}</string>
</dict>
</plist>
PLIST

# 5. Strip extended attributes & AppleDouble files, then sign
chmod -R u+w "$APP_BUNDLE"
xattr -cr "$APP_BUNDLE"
find "$APP_BUNDLE" -name '._*' -delete

if [[ -n "$APP_IDENTITY" ]]; then
  codesign --force --timestamp --options runtime --sign "$APP_IDENTITY" "$APP_BUNDLE"
else
  codesign --force --sign "-" "$APP_BUNDLE"
fi

codesign --verify --deep --strict "$APP_BUNDLE"
echo "Built and verified: $APP_BUNDLE (v${VERSION}, archs: ${ACTUAL_ARCHS})"

if [[ "$CREATE_DMG" == "1" ]]; then
  DMG_PATH="$DIST_DIR/TCP-Optimizer-${VERSION}.dmg"
  rm -f "$DMG_PATH"
  STAGE_DMG="$BUILD_TMP/dmg"
  mkdir -p "$STAGE_DMG"
  cp -R "$APP_BUNDLE" "$STAGE_DMG/"
  ln -s /Applications "$STAGE_DMG/Applications"
  hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE_DMG" -ov -format UDZO "$DMG_PATH" >/dev/null
  echo "Created disk image: $DMG_PATH"
fi
