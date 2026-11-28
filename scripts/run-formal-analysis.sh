#!/usr/bin/env sh
set -eu

RESULTS="${GARUDANET_FORMAL_RESULTS:-artifacts/formal}"

if ! command -v tamarin-prover >/dev/null 2>&1; then
  echo "tamarin-prover is required; formal evidence remains pending" >&2
  exit 2
fi

mkdir -p "$RESULTS"
tamarin-prover --version > "$RESULTS/tamarin-version.txt"

hash_model() {
  model="$1"
  output="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$model" > "$output"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$model" > "$output"
  else
    echo "sha256sum or shasum is required to bind proofs to models" >&2
    exit 2
  fi
}

expected_lemmas() {
  case "$1" in
    garudanet.spthy)
      cat <<'EOF'
honest_join_is_executable
downgrade_rejection_is_executable
gateway_authenticates_sensor
sensor_authenticates_gateway
gateway_commit_is_injective
sensor_commit_is_injective
accepted_suite_is_normative
ephemeral_key_erased_before_m3
no_ephemeral_key_reveal_during_m3_m4
sensor_session_keys_are_secret
gateway_session_keys_are_secret
EOF
      ;;
    garudanet_adversarial.spthy)
      cat <<'EOF'
honest_join_is_executable
gateway_replay_rejection_is_executable
sensor_replay_rejection_is_executable
request_downgrade_rejection_is_executable
response_downgrade_rejection_is_executable
sensor_revocation_rejection_is_executable
gateway_revocation_rejection_is_executable
gateway_accepts_only_normative_suite
sensor_accepts_only_normative_suite
gateway_commit_is_injective
sensor_commit_is_injective
revoked_sensor_cannot_be_accepted_after_revocation
revoked_gateway_cannot_be_accepted_after_revocation
EOF
      ;;
    garudanet_rekey.spthy)
      cat <<'EOF'
post_compromise_rekey_is_executable
sensor_authenticates_rekeyed_gateway
gateway_authenticates_rekeyed_sensor
gateway_rekey_commit_is_injective
rekey_ephemeral_key_erased_before_commit
no_rekey_ephemeral_reveal_after_sensor_commit
rekey_changes_directional_keys
sensor_post_compromise_rekey_keys_are_secret
gateway_post_compromise_rekey_keys_are_secret
EOF
      ;;
    garudanet_merkle.spthy)
      cat <<'EOF'
honest_join_is_executable
a_device_of_the_batch_joins_as_itself
only_devices_of_the_batch_are_accepted
accepted_commitment_is_the_certified_one
gateway_authenticates_sensor
sensor_authenticates_gateway
gateway_commit_is_injective
sensor_commit_is_injective
ephemeral_key_erased_before_m3
sensor_session_keys_are_secret
gateway_session_keys_are_secret
EOF
      ;;
    *)
      echo "no expected-lemma manifest for $1" >&2
      exit 2
      ;;
  esac
}

run_model() {
  model="$1"
  name=$(basename "$model" .spthy)
  base=$(basename "$model")

  options=""
  case "$base" in
    garudanet.spthy)
      prefix="tamarin"
      hash_file="$RESULTS/model-sha256.txt"
      ;;
    garudanet_merkle.spthy)
      prefix="tamarin-merkle"
      hash_file="$RESULTS/merkle-model-sha256.txt"
      # Eight verifying rules, one per leaf position. The two executability
      # lemmas are found by sequential depth-first search and not by the
      # default order, and the derivation check needs more than its default
      # five seconds on a loaded host; it is run to completion.
      options="--stop-on-trace=SEQDFS --derivcheck-timeout=0"
      ;;
    garudanet_adversarial.spthy)
      prefix="tamarin-adversarial"
      hash_file="$RESULTS/adversarial-model-sha256.txt"
      ;;
    garudanet_rekey.spthy)
      prefix="tamarin-rekey"
      hash_file="$RESULTS/rekey-model-sha256.txt"
      ;;
    *)
      echo "unsupported formal model: $model" >&2
      exit 2
      ;;
  esac

  proof="$RESULTS/${prefix}-proof.txt"
  summary="$RESULTS/${prefix}-summary.txt"
  hash_model "$model" "$hash_file"

  # --quit-on-warning prevents well-formedness or source-analysis warnings
  # from being mistaken for successful formal evidence.
  # shellcheck disable=SC2086
  tamarin-prover --prove --quit-on-warning $options "$model" > "$proof"

  grep -E '^(  )?[A-Za-z0-9_]+ \(all-traces\):|^(  )?[A-Za-z0-9_]+ \(exists-trace\):|verified|falsified|analysis incomplete|processing time' \
    "$proof" > "$summary" || true

  if grep -Eq 'falsified|analysis incomplete' "$proof"; then
    echo "Tamarin reported an unproved lemma in $model; inspect $proof" >&2
    exit 1
  fi

  expected_lemmas "$base" | while IFS= read -r lemma; do
    [ -n "$lemma" ] || continue
    if ! grep -Eq "${lemma}.*verified" "$proof"; then
      echo "Tamarin did not record ${lemma} as verified in $model" >&2
      exit 1
    fi
  done

  echo "verified $name -> $summary"
}

if [ "$#" -gt 0 ]; then
  for model in "$@"; do
    run_model "$model"
  done
else
  run_model security/model/garudanet.spthy
  run_model security/model/garudanet_adversarial.spthy
  run_model security/model/garudanet_rekey.spthy
  run_model security/model/garudanet_merkle.spthy
fi

echo "Tamarin evidence written to $RESULTS"
