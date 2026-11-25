# GarudaNet TLA+ state-machine model

`GarudaNetLifecycle.tla` is the executable state-transition model for the
system layer that is deliberately outside the Tamarin protocol model. It
explores the interleaving of:

- initial join, roster admission, revocation, epoch success, and explicit
  epoch failure;
- make-before-break rekey with active and pending generations;
- A/B slot writes, journal-head changes, hardware-counter advancement, key
  erasure, crashes, and restart;
- replay precheck, authentication, replay-window commit, packet loss,
  duplication, reordering, and replay;
- signed-manifest authorization, complete-image staging, version-floor
  advancement, activation, and disruption-safe fallback.

The state transition after a threshold is reached is:

```text
Active -> RekeyPrepared -> SlotWritten -> CounterAdvanced
       -> OldKeysErased -> RekeyCommitted -> Active
```

Crashes may occur between each transition. A crash after the monotonic counter
advances resumes from the prepared A/B slot rather than trying to boot the old
slot below the hardware epoch floor. Revocation may alter the candidate roster
before the prepared slot is written; after that durable threshold boundary,
the roster is frozen until commit.

## Checked properties

The composite `Safety` invariant includes:

- `NoReplayAcceptance`
- `AuthenticatedBeforeReplayCommit`
- `AtMostOneActiveGeneration`
- `CounterNeverDecreases`
- `NoBootBelowFirmwareFloor`
- `NoBootBelowConfigurationFloor`
- `FirmwareFloorNeverDecreases`
- `ConfigurationFloorNeverDecreases`
- `RecoveredStateMatchesJournalHead`
- `CommittedGenerationHasErasedPredecessor`
- `NoAggregateBelowThreshold`
- `RevokedNodeNeverEntersNewRoster`
- `ReplayWindowConsistent`
- `AuthorizedCompleteUpdateOnly`
- `DisruptionSafeUpdate`
- `NoBootBelowEpochCounter`

The last invariant was added after a mutation analysis of this model. A
seeded fault that boots the old slot below the hardware epoch counter
changed no variable that any other invariant read, so it passed. The model
now records the booted epoch and the counter it was checked against
(`bootEpoch`, `bootFloor`) on all three boot paths (`Restart`,
`RestartRekey`, `ActivateUpdate`), and the fault is rejected. The invariant
is a detector for a boot below the counter. In the unmodified model the
two fields are always equal, and it says nothing about a boot above the
counter.

The three-node lifecycle profile also checks, under strong progress fairness,
that pending epochs settle, durably prepared valid rekeys commit, recovery
finishes, and authorized complete updates install. Strong fairness expresses
the environmental assumption that an endlessly recurring crash cannot always
preempt the same enabled recovery or commit operation.

## Reproduce with TLC

The repository pins the official TLA+ tools 1.7.2 release and verifies both
its published SHA-1 and a repository-pinned SHA-256 before use:

```sh
scripts/fetch-tla-tools.sh
scripts/run-tla-analysis.sh
```

The runner executes three exhaustive finite profiles:

| Profile | Nodes | Focus | Properties |
| --- | ---: | --- | --- |
| `GarudaNetLifecycle_3.cfg` | 3 | rekey, A/B recovery, counters, update | safety + liveness |
| `GarudaNetReplay_3.cfg` | 3 | loss, duplication, reorder, replay | safety |
| `GarudaNetLifecycle_5.cfg` | 5 | larger roster and threshold interleavings | safety |

The focused profiles avoid taking the Cartesian product of every radio packet
with every firmware and rekey state. The combined transition relation remains
in the module and is enabled by the Apalache configuration. This division is a
bounded verification strategy, not a proof for arbitrary nodes or epochs.

## Bounded symbolic checking with Apalache

Fetch the pinned Apalache 0.63.0 archive (about 184 MiB) and run:

```sh
scripts/fetch-apalache.sh
GARUDANET_APALACHE_LENGTH=10 scripts/run-tla-analysis.sh --with-apalache
```

`GarudaNetLifecycle_Apalache.cfg` enables the full combined transition
relation for five nodes and larger finite domains. The model has explicit
Snowcat annotations and type-checks under Apalache 0.63.0. Apalache checks finite
executions up to the requested length. It is complementary to TLC's complete
enumeration of the smaller profiles and does not establish unbounded safety or
inductive invariance by itself.

## Abstraction boundary

This model does not prove the Rust implementation, atomicity of a specific
flash controller, secure-element monotonicity, boot-ROM correctness, or
cryptographic secrecy. Those require refinement mapping, hardware evidence,
and the Tamarin/implementation tests respectively. Model values represent
authenticated or unauthenticated packets; the cryptographic reason a packet
has that status is intentionally abstracted.

## Secure-aggregation release rules

`GarudaNetSecAgg.tla` is a separate, small model of rounds 2 to 4 of the
aggregation epoch in `backend/src/aggregation.rs`. It checks the counting
argument behind input privacy. `UniqueRoster` is Lemma 1 of
`security/secagg-privacy.md`, `NeverBoth` is the second half of Lemma 2, and
`NoExposure` is a consequence of Lemma 3 that is weaker than the lemma: the
model has no notion of a sum of several inputs, so the connectivity step of
the proof is not checked here.

The adversary is the transition relation. It chooses the participant set
each honest sensor masks against and the roster each honest sensor is shown,
independently per sensor and in any order. Corrupt sensors echo every roster
and surrender every share. Cryptography is abstracted: echo tags cannot be
forged and sealed shares reveal nothing.

Invariants:

- `UniqueRoster`: every honest release in the epoch refers to one roster.
- `NeverBoth`: the adversary never reaches the threshold for both the
  self-mask seed and the recovery seed of one honest sensor.
- `NoExposure`: no honest sensor has its self-mask seed and every pairwise
  seed in its mask set known to the adversary.

```sh
scripts/fetch-tla-tools.sh
scripts/run-secagg-model.sh
```

| Profile | Sensors | Threshold | Colluding | Expected |
| --- | ---: | ---: | ---: | --- |
| `safe_n3_t2_c0` | 3 | 2 | 0 | no error |
| `safe_n4_t3_c0` | 4 | 3 | 0 | no error |
| `safe_n4_t3_c1` | 4 | 3 | 1 | no error |
| `safe_n5_t4_c2` | 5 | 4 | 2 | no error |
| `safe_n5_t3_c0` | 5 | 3 | 0 | no error |
| `safe_n6_t4_c1` | 6 | 4 | 1 | no error |
| `reach_self_seed` | 4 | 3 | 1 | `NoSelfSeedRecovered` violated |
| `reach_recovery_seed` | 4 | 3 | 0 | `NoRecoverySeedRecovered` violated |
| `mutant_no_echo_quorum` | 5 | 3 | 0 | `NoExposure` violated |
| `mutant_echo_twice` | 3 | 2 | 0 | `NeverBoth` violated |
| `mutant_threshold_too_low` | 4 | 2 | 0 | `NeverBoth` violated |
| `mutant_threshold_too_low_colluding` | 3 | 2 | 1 | `NeverBoth` violated |
| `mutant_dropouts_release` | 3 | 2 | 0 | `NoExposure` violated |
| `mutant_participants_unchecked` | 3 | 2 | 0 | `NoExposure` violated |

Every safe profile except `safe_n4_t3_c0` sits exactly on the bound
`2t = n + c + 1`. The two reachability profiles show the invariants are not
vacuous: seeds are reconstructed in ordinary runs. Each mutant switches off
one rule of `SecAggNode::echo` or `SecAggNode::release`, or picks a threshold
with `2t <= n + c`, and must produce a counterexample.

`mutant_no_echo_quorum` is the instructive one. `NeverBoth` still holds in
it. The aggregator shows three different rosters to four sensors and
combines their releases to unmask a fifth, which is asked for nothing. The
echo quorum prevents this by forcing all honest releases onto one roster.

Honest sensors are declared symmetric, which is sound for these invariants.
The results are exhaustive for the listed sizes only. They do not cover
larger rosters, the cryptographic assumptions, or the Rust implementation.
