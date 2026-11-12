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
