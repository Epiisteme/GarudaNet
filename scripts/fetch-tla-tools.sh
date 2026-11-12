#!/usr/bin/env sh
set -eu

VERSION="1.7.2"
EXPECTED_SHA1="7f21faa2cdae3189e7d5fadb4488f0dfcc658407"
EXPECTED_SHA256="fa18543e44ed5974a85bd2c60c0dc16620ae117680ea8e693d2691999ed90b22"
DESTINATION="${GARUDANET_TLA_JAR:-.tools/tla/tla2tools-${VERSION}.jar}"
URL="https://github.com/tlaplus/tlaplus/releases/download/v${VERSION}/tla2tools.jar"

mkdir -p "$(dirname "$DESTINATION")"

if [ ! -f "$DESTINATION" ]; then
  command -v curl >/dev/null 2>&1 || {
    echo "curl is required to fetch TLC" >&2
    exit 2
  }
  temporary="${DESTINATION}.partial"
  trap 'rm -f "$temporary"' EXIT HUP INT TERM
  curl --fail --location "$URL" --output "$temporary"
  mv "$temporary" "$DESTINATION"
  trap - EXIT HUP INT TERM
fi

if command -v sha1sum >/dev/null 2>&1; then
  actual=$(sha1sum "$DESTINATION" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 1 "$DESTINATION" | awk '{print $1}')
else
  echo "sha1sum or shasum is required to verify TLC" >&2
  exit 2
fi

if [ "$actual" != "$EXPECTED_SHA1" ]; then
  echo "TLC checksum mismatch: expected $EXPECTED_SHA1, got $actual" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual_sha256=$(sha256sum "$DESTINATION" | awk '{print $1}')
else
  actual_sha256=$(shasum -a 256 "$DESTINATION" | awk '{print $1}')
fi

if [ "$actual_sha256" != "$EXPECTED_SHA256" ]; then
  echo "TLC SHA-256 mismatch: expected $EXPECTED_SHA256, got $actual_sha256" >&2
  exit 1
fi

echo "$DESTINATION"
