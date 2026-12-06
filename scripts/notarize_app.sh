#!/usr/bin/env bash
# Sign, notarize, staple, and Gatekeeper-verify `dist/TCP Optimizer.app` and
# its `.dmg` disk image using Apple's `notarytool`.
#
# Required environment variables:
#   APP_IDENTITY           e.g. "Developer ID Application: Your Name (TEAMID)"
#   NOTARY_PROFILE         Keychain profile created with `xcrun notarytool store-credentials`
#     -- OR --
#   APPLE_ID, APPLE_TEAM_ID, APPLE_APP_SPECIFIC_PASSWORD
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=$(python3 -c 'import tcp_optimizer; print(tcp_optimizer.APP_VERSION)')
APP_BUNDLE="$ROOT/dist/TCP Optimizer.app"
DMG_PATH="$ROOT/dist/TCP-Optimizer-${VERSION}.dmg"

if [[ -z "${APP_IDENTITY:-}" ]]; then
  echo "ERROR: Set APP_IDENTITY to your Developer ID Application certificate." >&2
  exit 1
fi

if [[ ! -d "$APP_BUNDLE" ]]; then
  echo "Building signed bundle first..."
  APP_IDENTITY="$APP_IDENTITY" "$ROOT/scripts/build_app.sh" --dmg "$@"
fi

NOTARY_AUTH=()
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  NOTARY_AUTH=(--keychain-profile "$NOTARY_PROFILE")
elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_TEAM_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" ]]; then
  NOTARY_AUTH=(
    --apple-id "$APPLE_ID"
    --team-id "$APPLE_TEAM_ID"
    --password "$APPLE_APP_SPECIFIC_PASSWORD"
  )
else
  echo "ERROR: Set NOTARY_PROFILE or (APPLE_ID + APPLE_TEAM_ID + APPLE_APP_SPECIFIC_PASSWORD)." >&2
  exit 1
fi

TARGET="$APP_BUNDLE"
if [[ -f "$DMG_PATH" ]]; then
  TARGET="$DMG_PATH"
fi

echo "Submitting $TARGET to Apple Notary Service..."
xcrun notarytool submit "$TARGET" "${NOTARY_AUTH[@]}" --wait

echo "Stapling notarization ticket..."
xcrun stapler staple "$APP_BUNDLE"
if [[ -f "$DMG_PATH" ]]; then
  xcrun stapler staple "$DMG_PATH"
fi

echo "Verifying Gatekeeper assessment..."
spctl --assess --type execute --verbose=2 "$APP_BUNDLE"
echo "Notarization and Gatekeeper verification passed."
