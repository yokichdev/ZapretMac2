#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ -f "$ROOT/build/macos/TrustedPayload.swift" ] || { echo "Run make build first" >&2; exit 1; }
/usr/bin/xcrun swiftc -O -parse-as-library \
  "$ROOT/macos/App/PortCore.swift" "$ROOT/macos/App/PortState.swift" \
  "$ROOT/build/macos/TrustedPayload.swift" "$ROOT/tests/controller.swift" \
  -o "$ROOT/build/macos/controller-test"
"$ROOT/build/macos/controller-test"
