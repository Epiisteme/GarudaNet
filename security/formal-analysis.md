# Formal / Symbolic Analysis Status

Three executable symbolic protocol models live under `security/model/`, and a
separate executable TLA+ system model lives under `security/tla/`. Reproduce
them with `scripts/run-formal-analysis.sh` and `scripts/run-tla-analysis.sh`.
Machine-checked results are not claimed until the pinned outputs are archived
under `artifacts/` and externally reviewed.

## State-machine model — TLA+ / TLC / Apalache

`security/tla/GarudaNetLifecycle.tla` covers the distributed state obligations
that are outside Tamarin's cryptographic protocol layer: roster and epoch
transitions, replay precheck/authenticate/commit ordering, A/B slots, journal
recovery, hardware counters, make-before-break key generations, key erasure,
firmware/configuration floors, signed update staging, and crash/restart.

TLC exhaustively checks focused three-node lifecycle and replay profiles and a
five-node lifecycle safety profile. The combined transition relation is also
configured for bounded symbolic checking with Apalache. See
`security/tla/README.md` for the exact invariants, fairness assumptions,
finite bounds, commands, and abstraction boundary.

## Protocol Model — Tamarin

### Scope
The primary model covers the authenticated M1-M4 join and mutual confirmation
sub-protocol from `backend/src/pqc_join.rs` and `backend/src/join.rs`. A bounded
adversarial refinement isolates downgrade, replay and revocation behavior. A
bounded rekey theory covers one fresh-secret recovery transition after complete
disclosure of the previous traffic keys. Crash recovery, repeated/concurrent
ratchets, arithmetic secure aggregation and secure-hardware refinement remain
separate proof obligations.

### Threat model
- Dolev-Yao active network adversary (ADV-1 + ADV-2 capabilities).
- Explicit PA, sensor-signing, gateway-signing and ephemeral-KEM compromise
  events. Authentication and secrecy lemmas state the relevant exceptions.
- Explicit old-session key disclosure before rekey. Recovery still depends on
  uncompromised long-term signing identities and an unrevealed fresh rekey
  ephemeral key.
- Linear credential-admission facts model the ordering boundary at revocation.

### Properties to verify
1. **Non-vacuity** — honest M1-M4 completion and downgrade rejection traces
   both exist.
2. **Authentication** — each uncompromised endpoint commit has a matching peer
   action over the identical transcript and directional keys.
3. **Secrecy** — the attacker cannot derive either session key unless a
   relevant signing credential was compromised before acceptance or the
   ephemeral KEM secret was exposed.
4. **Active-network protection** — attacker-controlled modification, replay
   and interleaving cannot produce a second commit for one transcript.
5. **Downgrade resistance** — every accepted M2 uses the normative suite.
6. **Ephemeral-key lifecycle** — M2 processing attests destruction of the
   ML-KEM private key before M3, and no later reveal is admitted.
7. **Request and response downgrade rejection** — both active tampering paths
   are executable and neither endpoint accepts a non-normative suite.
8. **Explicit replay rejection** — exact accepted M3 and M4 objects can be
   replayed by the attacker but cannot create another commit.
9. **Revocation ordering** — a credential may be accepted before its
   revocation event, but no new endpoint acceptance may occur afterward.
10. **Post-compromise recovery** — disclosure of both old directional keys
    does not disclose fresh rekey keys derived from a new KEM secret.
11. **Rekey authentication and lifecycle** — the rekey commits agree,
    gateway commit is injective, directional keys change, and the rekey
    ephemeral key is erased before sensor commit.

### Secure aggregation: game-based proof and TLA+ model
The aggregation layer is outside the Tamarin models. Its privacy is treated
in two parts.

- `security/secagg-privacy.md` defines the game `SumPriv`, states the
  theorem (an aggregator colluding with `c` sensors learns only the sum of
  the honest survivors' readings when `2t > n + c`), and proves it by a
  sequence of games under IND-CCA2 for ML-KEM-512, EUF-CMA for ML-DSA, AEAD
  security and a random-oracle idealisation of Ascon. The proof is written,
  not machine checked, and was corrected after one independent review.
- `security/tla/GarudaNetSecAgg.tla` model checks the combinatorial lemmas
  the proof depends on, in part: all honest releases in an epoch refer to one
  roster, the adversary never holds both secrets of one honest sensor, and no
  single honest input has every mask removed. The step that limits the
  adversary to one sum is not represented in the model. The adversary is unconstrained in which
  participant set and roster it shows each sensor. TLC checks these for
  rosters of three to six sensors and refutes six mutants, each of which
  removes one rule or violates the bound. One mutant, the protocol without
  the echo quorum, is an attack that was found by TLC and not anticipated in
  the design; it is now a regression test in `backend/src/aggregation.rs`.

Reproduce with `scripts/run-secagg-model.sh`.

## Tool
- Main join rules: `security/model/garudanet.spthy`
- Downgrade/replay/revocation rules:
  `security/model/garudanet_adversarial.spthy`
- Post-compromise rekey rules: `security/model/garudanet_rekey.spthy`
- Expected verification time: < 1 hour on a workstation.

## Evidence gate
- Machine-checked Tamarin lemma for each property.
- README in `security/model/` with instructions to reproduce.
- Game-based definition and proof in `security/secagg-privacy.md`.
- TLC results for `security/tla/GarudaNetSecAgg.tla` under `artifacts/tla/`.

`scripts/run-formal-analysis.sh` verifies 33 expected lemmas, uses
`--quit-on-warning`, archives each complete proof output, records the tool
version and separately hashes every input model. A proof is not accepted when
Tamarin reports `falsified` or `analysis incomplete`.

Full Rust refinement, a machine-checked aggregation proof, revocation-distribution latency,
multi-authority revocation, arbitrary-size/repeated ratchets, flash-controller
semantics, and secure-hardware correctness remain outside these abstractions.
