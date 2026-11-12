#!/usr/bin/env sh
set -eu

RESULTS="${GARUDANET_TLA_RESULTS:-artifacts/tla}"
JAR="${GARUDANET_TLA_JAR:-.tools/tla/tla2tools-1.7.2.jar}"
MODEL="security/tla/GarudaNetLifecycle.tla"
APALACHE_LENGTH="${GARUDANET_APALACHE_LENGTH:-10}"
APALACHE="${GARUDANET_APALACHE_BIN:-apalache-mc}"

if [ ! -f "$JAR" ]; then
  if [ "${GARUDANET_FETCH_TLA:-0}" = "1" ]; then
    JAR=$(scripts/fetch-tla-tools.sh)
  else
    echo "TLC is missing at $JAR; run scripts/fetch-tla-tools.sh" >&2
    exit 2
  fi
fi

command -v java >/dev/null 2>&1 || {
  echo "Java is required to run TLC" >&2
  exit 2
}

mkdir -p "$RESULTS"
java -cp "$JAR" tlc2.TLC -help > "$RESULTS/tlc-help.txt" 2>&1 || true

hash_file() {
  input="$1"
  output="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$input" > "$output"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$input" > "$output"
  else
    echo "sha256sum or shasum is required to bind results to inputs" >&2
    exit 2
  fi
}

run_tlc() {
  name="$1"
  config="$2"
  output="$RESULTS/${name}.log"

  java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -workers auto -metadir "$RESULTS/states-$name" \
    -config "$config" "$MODEL" > "$output" 2>&1
  cat "$output"

  if ! grep -q "Model checking completed. No error has been found." "$output"; then
    echo "TLC did not complete cleanly for $config" >&2
    exit 1
  fi
  hash_file "$config" "$RESULTS/${name}-config-sha256.txt"
}

hash_file "$MODEL" "$RESULTS/model-sha256.txt"
run_tlc lifecycle-3 security/tla/GarudaNetLifecycle_3.cfg
run_tlc replay-3 security/tla/GarudaNetReplay_3.cfg
run_tlc lifecycle-5 security/tla/GarudaNetLifecycle_5.cfg

if [ "${1:-}" = "--with-apalache" ]; then
  if ! command -v "$APALACHE" >/dev/null 2>&1; then
    if [ "${GARUDANET_FETCH_APALACHE:-0}" = "1" ]; then
      APALACHE=$(scripts/fetch-apalache.sh)
    else
      echo "apalache-mc is required; run scripts/fetch-apalache.sh" >&2
      exit 2
    fi
  fi
  "$APALACHE" version > "$RESULTS/apalache-version.txt"
  "$APALACHE" --out-dir="$RESULTS/apalache" check \
    --config=security/tla/GarudaNetLifecycle_Apalache.cfg \
    --length="$APALACHE_LENGTH" \
    --inv=Safety \
    --no-deadlock \
    "$MODEL" > "$RESULTS/apalache.log" 2>&1
  cat "$RESULTS/apalache.log"
else
  printf '%s\n' \
    "Apalache not requested; run scripts/run-tla-analysis.sh --with-apalache" \
    > "$RESULTS/apalache-pending.txt"
fi

echo "TLA+ evidence written to $RESULTS"
