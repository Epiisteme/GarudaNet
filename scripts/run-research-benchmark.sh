#!/usr/bin/env sh
set -eu

RESULTS="${GARUDANET_RESEARCH_RESULTS:-artifacts/research}"
mkdir -p "$RESULTS"
rustc --version > "$RESULTS/rustc-version.txt"
cargo --version > "$RESULTS/cargo-version.txt"
git rev-parse HEAD > "$RESULTS/git-commit.txt"
cargo run --release -p garudanet --bin garudanet-bench -- \
  --output "$RESULTS/host-benchmark.json"
echo "Host research evidence written to $RESULTS"
