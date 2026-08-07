#!/usr/bin/env sh
set -eu

MODEL="${1:-security/model/garudanet.spthy}"
RESULTS="${GARUDANET_FORMAL_RESULTS:-artifacts/formal}"

if ! command -v tamarin-prover >/dev/null 2>&1; then
  echo "tamarin-prover is required; formal evidence remains pending" >&2
  exit 2
fi

mkdir -p "$RESULTS"
tamarin-prover --version > "$RESULTS/tamarin-version.txt"
tamarin-prover "$MODEL" --prove > "$RESULTS/tamarin-proof.txt"
echo "Tamarin evidence written to $RESULTS"
