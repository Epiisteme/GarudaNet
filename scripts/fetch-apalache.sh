#!/usr/bin/env sh
set -eu

VERSION="0.63.0"
EXPECTED_SHA256="a756e96af249bf33cd7629667a49472cb26ac8227c48583da139b414834d59df"
ROOT="${GARUDANET_APALACHE_ROOT:-.tools/apalache/${VERSION}}"
ARCHIVE="${ROOT}/apalache-${VERSION}.tgz"
URL="https://github.com/apalache-mc/apalache/releases/download/v${VERSION}/apalache-${VERSION}.tgz"

mkdir -p "$ROOT"

if [ ! -f "$ARCHIVE" ]; then
  command -v curl >/dev/null 2>&1 || {
    echo "curl is required to fetch Apalache" >&2
    exit 2
  }
  temporary="${ARCHIVE}.partial"
  trap 'rm -f "$temporary"' EXIT HUP INT TERM
  curl --fail --location "$URL" --output "$temporary"
  mv "$temporary" "$ARCHIVE"
  trap - EXIT HUP INT TERM
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$ARCHIVE" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')
else
  echo "sha256sum or shasum is required to verify Apalache" >&2
  exit 2
fi

if [ "$actual" != "$EXPECTED_SHA256" ]; then
  echo "Apalache checksum mismatch: expected $EXPECTED_SHA256, got $actual" >&2
  exit 1
fi

if [ ! -x "$ROOT/bin/apalache-mc" ]; then
  tar -xzf "$ARCHIVE" -C "$ROOT" --strip-components=1
fi

echo "$ROOT/bin/apalache-mc"
