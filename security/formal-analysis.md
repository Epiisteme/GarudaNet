# Formal / Symbolic Analysis Status

An executable symbolic model now lives at `security/model/garudanet.spthy`.
Reproduce it with `scripts/run-formal-analysis.sh`. Machine-checked results are
not claimed until the pinned Tamarin output is archived under
`artifacts/formal/` and externally reviewed.

## Protocol Model — Tamarin / ProVerif

### Scope
Model the authenticated join, rekey, and confirmation sub-protocols
(from `backend/src/pqc_join.rs` and `backend/src/join.rs`).

### Threat model
- Dolev-Yao active network adversary (ADV-1 + ADV-2 capabilities).
- Long-term keys are initially uncompromised; adversary may corrupt
  at most `t-1` sensors.
- PA key is never compromised.

### Properties to verify
1. **Agreement** — If gateway accepts epoch `E` with survivor roster `R`,
   then every listed survivor intended to contribute to `E`.
2. **Secrecy** — An adversary controlling `< t` sensors learns nothing
   about the plaintext reading of any honest sensor.
3. **Authentication** — Session keys are established only if both parties
   possess the intended peer's certificate and the full transcript binds
   certificates, KEM ciphertext, parameters, and nonces.
4. **Replay prevention** — A signed attestation for epoch `E` cannot be
   accepted by the gateway policy for any later epoch `E' > E`.
5. **Fail closed** — If `< t` survivors exist after dropouts, the
   aggregator state transitions to `Failed` and no attestation is emitted.

### Separate note — SecAgg dropout (game-based or UC-style)
- Model the masking scheme as a secure aggregation protocol in the
  universal composability (UC) framework, or provide a game-based
  security proof.
- Key result: the protocol realizes the ideal functionality
  `F_SecAgg` (each party inputs a vector; adversary sees only the sum
  and may drop up to `n - t` parties) under the assumption that Ascon
  is a PRF and the XOR/arithmetic mask is a one-time pad.

## Tool
- Tamarin prover rules: `security/model/garudanet.spthy`
- Expected verification time: < 1 hour on a workstation.

## Deliverable
- Machine-checked Tamarin/ProVerif lemma for each property.
- README in `security/model/` with instructions to reproduce.
- UC-style security note in `security/secagg-security-note.md`.

The supplied model covers mutual agreement, fixed-suite acceptance,
single-use sequence acceptance, crash-before-commit recovery and
post-compromise fresh-secret rekeying. Full Rust refinement, arithmetic masking
and secure-hardware semantics remain outside the symbolic abstraction.
