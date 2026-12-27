#!/bin/sh
# Compile an on-demand package importer. Only the pinned manifest is embedded.
set -eu
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.25.5}"
if [ "$#" != 1 ]; then echo 'usage: build.sh OUTPUT' >&2; exit 2; fi
out=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")"
export SDKROOT=$(/usr/bin/xcrun --sdk iphoneos --show-sdk-path)
export CC=$(/usr/bin/xcrun --sdk iphoneos --find clang)
export CGO_ENABLED=1 GOOS=ios GOARCH=arm64 IPHONEOS_DEPLOYMENT_TARGET=26.0
export CGO_CFLAGS="-target arm64-apple-ios26.0 -isysroot $SDKROOT"
export CGO_LDFLAGS="-target arm64-apple-ios26.0 -isysroot $SDKROOT"
go build -trimpath -buildvcs=false -mod=readonly -ldflags='-s -w' -o "$out" .
/usr/bin/codesign --force --sign - --identifier org.hackios.annibale-bootstrap "$out"
/usr/bin/codesign --verify "$out"
