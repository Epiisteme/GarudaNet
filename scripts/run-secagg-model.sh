#!/usr/bin/env sh
# Model-checks the echo and release rules of the secure-aggregation unmask
# rounds (security/tla/GarudaNetSecAgg.tla).
#
# Safe profiles must complete with no error. Reachability profiles and
# mutants must each end in the named invariant violation: a reachability
# profile that passed would mean the safety results are vacuous, and a
# mutant that passed would mean the model cannot see the rule it removes.
#
# GARUDANET_SECAGG_FULL=0 skips the largest safe profile (six sensors, one
# colluding), which explores over ten million distinct states. The mutant
# without the echo quorum is the other slow profile: TLC visits about twenty
# million states before it reaches the counterexample.
set -eu

RESULTS="${GARUDANET_TLA_RESULTS:-artifacts/tla}"
JAR="${GARUDANET_TLA_JAR:-.tools/tla/tla2tools-1.7.2.jar}"
MODEL="security/tla/GarudaNetSecAgg.tla"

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

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" > "$2"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" > "$2"
  else
    echo "sha256sum or shasum is required to bind results to inputs" >&2
    exit 2
  fi
}

tlc() {
  name="$1"
  config="security/tla/GarudaNetSecAgg_${name}.cfg"
  output="$RESULTS/secagg-${name}.log"
  # TLC exits non-zero on an invariant violation, which is the expected
  # outcome for reachability profiles and mutants.
  java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -workers auto -metadir "$RESULTS/states-secagg-$name" \
    -config "$config" "$MODEL" > "$output" 2>&1 || true
  hash_file "$config" "$RESULTS/secagg-${name}-config-sha256.txt"
}

expect_safe() {
  tlc "$1"
  if ! grep -q "Model checking completed. No error has been found." "$RESULTS/secagg-$1.log"; then
    echo "FAIL $1: TLC did not complete cleanly; see $RESULTS/secagg-$1.log" >&2
    exit 1
  fi
  states=$(sed -n 's/^\([0-9]*\) states generated, \([0-9]*\) distinct states found.*/\2/p' \
    "$RESULTS/secagg-$1.log" | tail -1)
  echo "ok   $1: no error, $states distinct states"
}

expect_violation() {
  tlc "$1"
  if ! grep -q "Invariant $2 is violated" "$RESULTS/secagg-$1.log"; then
    echo "FAIL $1: expected a violation of $2; see $RESULTS/secagg-$1.log" >&2
    exit 1
  fi
  echo "ok   $1: $2 violated, as required"
}

hash_file "$MODEL" "$RESULTS/secagg-model-sha256.txt"

expect_safe safe_n3_t2_c0
expect_safe safe_n4_t3_c0
expect_safe safe_n4_t3_c1
expect_safe safe_n5_t4_c2
expect_safe safe_n5_t3_c0
if [ "${GARUDANET_SECAGG_FULL:-1}" = "1" ]; then
  expect_safe safe_n6_t4_c1
else
  echo "skip safe_n6_t4_c1 (GARUDANET_SECAGG_FULL=0)"
fi

expect_violation reach_self_seed NoSelfSeedRecovered
expect_violation reach_recovery_seed NoRecoverySeedRecovered

expect_violation mutant_no_echo_quorum NoExposure
expect_violation mutant_echo_twice NeverBoth
expect_violation mutant_threshold_too_low NeverBoth
expect_violation mutant_threshold_too_low_colluding NeverBoth
expect_violation mutant_dropouts_release NoExposure
expect_violation mutant_participants_unchecked NoExposure

echo "TLC secure-aggregation evidence written to $RESULTS"
