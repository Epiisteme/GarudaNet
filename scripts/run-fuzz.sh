#!/usr/bin/env sh
# Runs every cargo-fuzz target for a fixed time under AddressSanitizer.
#
#   scripts/run-fuzz.sh [seconds per target, default 300]
#
# Requires a nightly toolchain and cargo-fuzz (`cargo install cargo-fuzz`).
# The fuzz crate has its own lockfile, pinned to the workspace versions.
# Seeds for the parser targets are generated from the protocol code first.
# The script fails if any target crashes, times out or leaves an artifact.
set -eu

SECONDS_PER_TARGET="${1:-300}"
TARGETS="fuzz_frame_open fuzz_join_decode fuzz_fragment_reassembly fuzz_journal_recover fuzz_gateway_verify fuzz_secagg_decode fuzz_core_join fuzz_core_secagg fuzz_link fuzz_core_mask_keys"

command -v cargo >/dev/null 2>&1 || { echo "cargo is required" >&2; exit 2; }
cargo fuzz --version >/dev/null 2>&1 || {
  echo "cargo-fuzz is required: cargo install cargo-fuzz" >&2
  exit 2
}

cargo run -p garudanet --release --example fuzz_seeds -- fuzz/corpus

status=0
for target in $TARGETS; do
  mkdir -p "fuzz/corpus/$target"
  # The join objects are up to 9,374 bytes; let every target see whole ones.
  if ! (cd fuzz && cargo fuzz run "$target" -- \
      -max_total_time="$SECONDS_PER_TARGET" -max_len=12288 -timeout=25 \
      -print_final_stats=1); then
    echo "FAIL $target" >&2
    status=1
  fi
done

if [ -d fuzz/artifacts ] && [ -n "$(find fuzz/artifacts -type f 2>/dev/null)" ]; then
  echo "fuzz artifacts were written:" >&2
  find fuzz/artifacts -type f >&2
  status=1
fi
exit "$status"
