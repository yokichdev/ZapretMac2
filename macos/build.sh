#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
BUILD="$ROOT/build/macos"
DIST="$ROOT/dist"
APP="$BUILD/ZapretPort.app"
CONTENTS="$APP/Contents"
MACOS="$CONTENTS/MacOS"
RESOURCES="$CONTENTS/Resources"
SDK=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
SWIFTC=$(/usr/bin/xcrun -f swiftc)
CLANG=$(/usr/bin/xcrun -f clang)

/bin/rm -rf "$BUILD"
/bin/mkdir -p "$MACOS" "$RESOURCES" "$DIST"
/usr/bin/make -C "$ROOT/nfq" clean mac CC="$CLANG" SDKROOT="$SDK"
/usr/bin/ditto "$ROOT/macos/Payload" "$RESOURCES/Payload"
/usr/bin/plutil -extract CFBundleShortVersionString raw -o "$RESOURCES/Payload/VERSION" "$ROOT/macos/Info.plist"
/bin/cp "$ROOT/nfq/utunws" "$RESOURCES/Payload/bin/zport-engine"
/usr/bin/codesign --force --sign - "$RESOURCES/Payload/bin/zport-engine"
/usr/bin/python3 "$ROOT/tools/make-payload-manifest.py" "$RESOURCES/Payload" > "$BUILD/TrustedPayload.swift"
"$SWIFTC" -O -parse-as-library -sdk "$SDK" -target x86_64-apple-macos14.0 -framework AppKit "$ROOT/macos/App/ZapretMacApp.swift" "$ROOT/macos/App/PortCore.swift" "$ROOT/macos/App/PortState.swift" "$BUILD/TrustedPayload.swift" -o "$BUILD/ZapretMac-x86_64"
"$SWIFTC" -O -parse-as-library -sdk "$SDK" -target arm64-apple-macos14.0 -framework AppKit "$ROOT/macos/App/ZapretMacApp.swift" "$ROOT/macos/App/PortCore.swift" "$ROOT/macos/App/PortState.swift" "$BUILD/TrustedPayload.swift" -o "$BUILD/ZapretMac-arm64"
/usr/bin/lipo -create "$BUILD/ZapretMac-x86_64" "$BUILD/ZapretMac-arm64" -output "$MACOS/ZapretPort"
/bin/cp "$ROOT/macos/Info.plist" "$CONTENTS/Info.plist"
/bin/chmod 755 "$MACOS/ZapretPort" "$RESOURCES/Payload/bin/zport-engine" "$RESOURCES/Payload/install.sh" "$RESOURCES/Payload/run.sh" "$RESOURCES/Payload/restart.sh" "$RESOURCES/Payload/stop.sh" "$RESOURCES/Payload/test-strategies.sh" "$RESOURCES/Payload/watchdog.sh"
/usr/bin/codesign --force --sign - "$APP"
/bin/rm -f "$DIST/ZapretPort-macOS-universal.zip"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$APP" "$DIST/ZapretPort-macOS-universal.zip"
/usr/bin/file "$MACOS/ZapretPort" "$RESOURCES/Payload/bin/zport-engine"
/usr/bin/codesign --verify --deep --strict "$APP"
