#!/bin/sh
set -eu

: "${PQM4_ROOT:?Set PQM4_ROOT to a pinned mupq/pqm4 checkout}"
PLATFORM="${PQM4_PLATFORM:-nucleo-l4r5zi}"
SCHEMES="${PQM4_SCHEMES:-ml-kem-512 ml-dsa-44}"
RESULTS="${GARUDANET_RESULTS:-$(pwd)/artifacts/pqm4}"

mkdir -p "$RESULTS"
# pqm4 is executed from its own checkout. Resolve the evidence directory first
# so caller-provided relative paths remain anchored to the GarudaNet checkout.
RESULTS="$(cd "$RESULTS" && pwd -P)"
cd "$PQM4_ROOT"

# pqm4 performs functional failure tests, cross-implementation deterministic
# vector comparison, Cortex-M4 cycle/stack benchmarks, and ELF code-size runs.
python3 test.py --platform "$PLATFORM" $SCHEMES
python3 testvectors.py --platform "$PLATFORM" $SCHEMES
python3 benchmarks.py --platform "$PLATFORM" $SCHEMES
python3 convert_benchmarks.py csv > "$RESULTS/benchmarks.csv"

git rev-parse HEAD > "$RESULTS/pqm4-commit.txt"
arm-none-eabi-gcc --version | sed -n '1p' > "$RESULTS/toolchain.txt"
printf '%s\n' "platform=$PLATFORM" "schemes=$SCHEMES" > "$RESULTS/run-config.txt"

echo "GarudaNet pqm4 evidence written to $RESULTS"
