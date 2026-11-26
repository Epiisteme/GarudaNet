# Secure aggregation: privacy definition and proof

Status of this document: a security definition, a theorem and a proof by
game hopping for the aggregation layer in `backend/src/aggregation.rs` and
`backend/src/mask_keys.rs`. Parts of the combinatorial core are also model
checked (`security/tla/GarudaNetSecAgg.tla`). The cryptographic reduction is
written, not machine checked. An independent adversarial review found no
attack on the lemmas and several errors in the first draft of the reduction;
this is the corrected version. It has had no other external review. Section 9
lists what is not covered.

## 1. What is claimed

An adversary that controls the network, the aggregator, the gateway and up to
`c` sensors learns nothing about the readings of the honest sensors in an
epoch beyond one value: the sum of the readings of the honest sensors whose
masked inputs were included in that epoch's aggregate. The claim holds for
every epoch of a mask-key generation, including epochs in which sensors drop
out and later return, provided

```text
2t > n + c        and        n - c >= 2
```

where `n` is the roster size and `t` the threshold. `collusion_bound(n, t)`
in the code returns the largest admissible `c`. At the default profile
(`n = 32`, `t = 22`) it is 11. At the smallest threshold the configuration
accepts (`t = 17`) it is 1.

No claim is made about the correctness of the released sum against a
malicious sensor or a malicious aggregator. Section 8 states what integrity
the layer does provide.

## 2. Protocol

Notation. `U` is the roster of one mask-key generation, `|U| = n`. Identifiers
are in `1..=64` and double as Shamir abscissae. `H` is a hash (Ascon-Hash256),
`F` a keyed derivation (Ascon-XOF128 with a 32-byte key prefix and a
length-framed label), `G` the mask expansion (`crypto::expand_mask`), and
arithmetic on readings is in `Z_{2^32}` per coordinate.

**Setup, once per generation (`mask_keys.rs`).** Every sensor `i` publishes a
fresh ML-KEM-512 public key `ek_i` signed with its ML-DSA identity. For every
pair `i < j`, sensor `i` encapsulates to `ek_j` and signs the digests of all
its ciphertexts together with a digest of every advertised key. Sensor `j`
verifies that signature under `i`'s provisioning-authority certificate before
it decapsulates, and answers with a key-confirmation tag. Both derive

```text
r_ij = KDF(ss_ij, transcript_ij, "mask-seed", (i, j))
```

where the transcript binds cluster, generation, both identifiers, both
certificates, the advertised-key digest and the ciphertext. The generation
key is erased when setup finishes. The roots `r_ij` are never transmitted,
shared or revealed.

**Epoch `e` (`aggregation.rs`, `protocol.rs`).**

| Round | Sensor `i` | Aggregator |
| --- | --- | --- |
| 1 deal | Samples a self-mask seed `b_i` and a recovery seed `a_i`. Shamir-shares both, `t` of `n`. Seals share pair `j` under `F(r_ij, "share-wrap", e, i, j)`. Publishes a commitment to each share and to each secret, and for every peer `j` the hint `k_ij XOR F(a_i, "pair-recovery-pad", e, i, j)` with `k_ij = F(r_ij, "pair-mask", e)`. | Collects deals, fixes the participant set `P`, routes sealed shares. |
| 2 mask | Checks `i in P`, `|P| >= t`. Sends `y_i = x_i + G(b_i) + sum_{j in P, j != i} (+/-) G(k_ij)`. Once per epoch. | Collects masked inputs, fixes the survivors `S`, signs the roster `R = (P, S)`. |
| 3 echo | If `i in S`, `|S| >= t`, `S subseteq P`, and `P` is exactly the set `i` masked against: sends every other survivor `j` the tag `MAC(F(r_ij, "roster-echo", e, i, j), H(R))`. One roster per epoch. | Relays the tags. It holds none of the keys. |
| 4 release | Once valid tags for the echoed roster have arrived from `t - 1` other survivors: releases its share of `b_v` for every `v in S` and its share of `a_d` for every `d in P \ S`. Erases its epoch secrets. | Verifies each share against the dealer's commitment. Reconstructs `b_v` for survivors and `a_d` for dropouts, checks the secret commitments, derives `k_dv` for every survivor `v` from the hints, removes the masks, signs the sum. |

Epoch numbers strictly increase at every sensor (`SecAggNode::deal`). The
highest dealt epoch must survive a reset in monotonic storage.

## 3. Adversary and assumptions

The adversary `A` statically corrupts a set `C` of sensors, `|C| = c`, and
controls the aggregator, the gateway and all message delivery. It can drop,
delay, reorder, replay and inject any message, tell different sensors
different participant sets and different rosters, and declare any sensor a
dropout while holding that sensor's masked input. The provisioning authority
is trusted and its key is not compromised.

The roster, the threshold and the corrupt set are fixed before key
establishment, and every honest sensor is configured with the same roster and
threshold.

| # | Assumption | Used for |
| --- | --- | --- |
| A1 | ML-KEM-512 is IND-CCA2 secure. | Secrecy of `r_ij` between honest sensors. One generation key decapsulates several ciphertexts, including one resubmitted by a corrupt sender. |
| A2 | ML-DSA-44 and ML-DSA-65 are EUF-CMA secure. | Authenticity of advertised keys and of ciphertext digests. |
| A3 | Ascon-XOF128 and Ascon-Hash256 are independent random oracles. | Every key derivation, mask expansion, recovery pad, commitment, digest and echo tag. The two functions share one permutation, so independence is an idealisation. |
| A4 | Ascon-AEAD128 is IND-CPA and INT-CTXT secure. | Confidentiality and integrity of sealed shares. |
| A5 | Honest sensors have sound entropy and keep `last_epoch` monotonic across resets. | Freshness of `a_i`, `b_i` and of polynomial coefficients; one-time use of masks. |

Oracle inputs are distinct by construction and not by length framing in every
case. `kdf` and `mac` frame their label. `pair_mask_seed` (`epoch_seed`),
`expand_mask` and `derive_key` do not; their inputs begin with a 32-byte
secret or a fixed label and end with fixed-length fields, and the labels
differ within their first bytes. Self-mask and pairwise mask streams share
the form `seed || "pm" || epoch` and are separated only by their seeds.

## 4. Definition

**Game `SumPriv`.** The challenger runs the setup for all honest sensors with
`A` controlling delivery, then picks a bit `beta`. In each epoch `A` chooses,
for every honest sensor `v`, two readings `x_v^0` and `x_v^1`. An honest
sensor that masks in that epoch masks `x_v^beta`. `A` schedules every message
and supplies every value an honest sensor receives. At the end `A` outputs a
guess.

The challenger then inspects each epoch. If honest sensors released shares
for two different rosters, `A` wins. Otherwise let `R_e = (P_e, S_e)` be the
roster honest sensors released for, if any, and let

```text
L_e = honest sensors in S_e that masked in e    if c + (honest sensors that released for R_e) >= t,
L_e = empty set                                 otherwise.
```

If `sum_{v in L_e} x_v^0 != sum_{v in L_e} x_v^1` in some epoch, the
challenger replaces the guess by a uniformly random bit. `A` wins if the
resulting bit equals `beta`. The protocol is sum-private if every efficient
`A` wins with probability at most `1/2` plus a negligible amount.

The definition lets `A` pick the readings of honest sensors outside `L_e`
freely and differently in the two worlds. It therefore covers a sensor that
`A` falsely declares a dropout while holding its masked input, and a sensor
that drops in one epoch and returns in the next. It does not constrain how
`L_e` varies from epoch to epoch; see Section 7.

## 5. Structural lemmas

Fix an epoch and write `Hn = U \ C`. An honest sensor that masked did so
against one set `M_v` with `v in M_v` and `|M_v| >= t`.

**Lemma 1 (one roster).** If `2t > n + c` and no echo tag of an honest sensor
is forged, all honest sensors that release shares in the epoch release for
the same roster.

*Proof.* An honest sensor releases for `R` only after it has echoed `R` and
verified echo tags over the digest of `R` from `t - 1` other members of `S`.
Without a forgery, at least `t - c` honest sensors,
counting the releasing one, echoed `R`. An honest sensor echoes one roster
per epoch. Two released rosters would need two disjoint sets of `t - c`
honest sensors, so `2(t - c) <= n - c`, which contradicts `2t > n + c`. ∎

**Lemma 2 (which seeds are reconstructed).** Let `R = (P, S)` be the released
roster. A sensor's share of `b_v` leaves an honest holder only if `v in S`,
and its share of `a_v` only if `v in P \ S`. Hence, for honest `v`, the
adversary obtains at most `c < t` shares of `b_v` unless `v in S`, and at
most `c < t` shares of `a_v` unless `v in P \ S`. It never reaches the
threshold for both.

*Proof.* `SecAggNode::release` partitions the participants by the single
roster it accepts. By Lemma 1 every honest release uses the same partition.
The aggregator-side decoder and `accept_release` additionally refuse a
release that names one dealer in both kinds, but privacy does not rely on
that. ∎

**Lemma 3 (every honest input keeps a hidden mask).** Assume `2t > n + c` and
`n - c >= 2`. Let `E` be the set of honest sensors that echoed the released
roster `R = (P, S)`. Every `u in E` masked against exactly `P` and is in `S`.
For every honest sensor `v` that masked, either `b_v` is not reconstructed,
or there is `u in E`, `u != v`, with `u in M_v` and `v in M_u`, and the
pairwise seed `k_uv` is not derivable by `A`.

*Proof.* If some honest sensor released, `|E| >= t - c` as in Lemma 1, and
`t - c >= 2` because `2(t - c) > n - c >= 2`. Suppose `b_v` is reconstructed.
By Lemma 2, `v in S`. If `v in E` then `M_v = P`, which contains `S` and so
all of `E`; pick any `u in E` other than `v`. If `v` is not in `E`, then
`|M_v| + |E| >= 2t - c > n`, so `M_v` and `E` intersect in some `u != v`. In
both cases `u in M_v`, and `v in S subseteq P = M_u`. The seed `k_uv` can be
derived only from `r_uv`, which stays between two honest sensors, or from a
hint and `a_u` or `a_v`. Both `u` and `v` are in `S`, so by Lemma 2 neither
recovery seed is reconstructed. ∎

**Corollary (connectivity).** On `L` (honest survivors that masked), take
the graph with an edge `{u, v}` whenever `u in M_v`, `v in M_u` and `A` holds
fewer than `t` shares of `a_u` and of `a_v`. Every member of `E` is adjacent
to every other, and by Lemma 3 every other member of `L` is adjacent to a
member of `E`. The graph is connected.

**Why the echo quorum is necessary.** Without it Lemma 1 fails, and with it
Lemma 3. With `n = 5`, `t = 3`, `c = 0`, an aggregator can give sensors 1 and
4 the participant view `{1,2,3,4}`, sensor 2 the view `{1,2,4}`, and sensors
3 and 5 the full view, then show sensor 1 the roster with survivors
`{1,2,3}`, sensor 4 the roster with survivors `{2,3,4}`, and sensors 3 and 5
the roster with survivors `{2,3,5}`. No sensor is asked for both of its own
secrets, yet the releases contain three shares of `b_2`, of `a_1` and of
`a_4`: every mask on sensor 2's input. TLC found this trace
(`GarudaNetSecAgg_mutant_no_echo_quorum.cfg`). The test
`mixed_roster_attack_is_stopped_by_the_echo_quorum` replays it against the
implementation, where no sensor gathers a quorum.

## 6. Theorem and proof

**Theorem.** Under A1 to A5, if `2t > n + c` and `n - c >= 2`, the protocol
is sum-private in the random-oracle model. The result is asymptotic. The
advantage of `A` is bounded by its advantages against A1, A2 and A4 summed
over honest pairs and epochs, plus `2^-128` per attempted echo-tag forgery
and `2^-256` per oracle query. No claim is made that this bound is tight.

*Proof.* A sequence of games.

- **G0.** The game `SumPriv`.
- **G1, signatures.** Abort if an honest sensor accepts an advertised key or
  a ciphertext digest list that the claimed honest sender did not sign (A2).
  Afterwards every ciphertext an honest sensor decapsulates in the name of an
  honest sender is one that sender produced for its key. A corrupt sender may
  still resubmit such a ciphertext in its own name; the recipient then
  derives a root for the corrupt pair from the same shared secret under a
  different transcript and publishes a confirmation tag derived from it.
- **G2, encapsulation.** For every ciphertext an honest sensor produced for
  an honest sensor's key, replace the shared secret `K` by an independent
  uniform string in all of its uses (A1). The reduction answers the other
  decapsulations with its oracle and a resubmitted challenge ciphertext with
  the challenge key.
- **G3, derivations.** `K` occurs only as an oracle input and is uniform, so
  `A` queries the oracle on it with probability at most `2^-256` per query.
  Otherwise the roots derived from `K` under distinct transcripts are uniform
  and independent. Each honest root in turn occurs only as an oracle input,
  so the epoch pairwise seeds, share-wrap keys, echo keys and confirmation
  keys of honest pairs are uniform and independent of each other, of the
  published confirmation tags, and across epochs.
- **G4, forgeries.** Abort if an honest sensor counts an echo tag attributed
  to an honest sensor that did not echo a roster with that digest, if two
  rosters have the same digest, or if an honest sensor opens a sealed share
  its honest dealer did not produce (A3, A4). Lemmas 1 to 3 now hold in every
  run and the first winning condition never occurs.
- **G5, sealed shares.** Replace the plaintext of every sealed share pair
  between honest sensors by zeros (A4; each key is uniform and used once).
  Honest holders still release the true shares when the protocol says so.
- **G6, no oracle query on a hidden seed.** Call `b_v` or `a_v` *open* once
  `A` holds `t` shares of it, and `k_uv` open once `a_u` or `a_v` is. Abort
  if `A` queries an oracle on `b_v`, `a_v`, `k_uv` or a share value it does
  not hold before that value is open. Until the first such query the view is
  independent of every seed that is not open: fewer than `t` shares are
  independent of the secret; commitments are oracle outputs on unqueried
  inputs; a hint is `k_uv` XOR an oracle output keyed by `a_u`, uniform while
  `a_u` is not open; sealed shares encrypt zeros; masked inputs contain the
  seeds only through oracle outputs. A seed has 256 bits of entropy, so the
  query succeeds with probability at most `2^-256`. If `a_v` is opened while
  `a_u` is not, `A` learns `k_uv` and one pad of `a_u`, a single oracle
  output. At the end every mask stream and pad under a seed that is not open
  is uniform and independent of the rest of the view, except that the stream
  of `k_uv` enters `y_u` and `y_v` with opposite signs when each masked
  against the other. This hop is information-theoretic given the oracle and
  involves no reduction, so it does not matter that `A` chooses the roster,
  and with it the seeds to be opened, after seeing the deals and inputs.
- **G7.** For every honest `v` that masked and whose `b_v` is not open at the
  end, replace `y_v` by a uniform vector. This covers every honest sensor
  that masked and is outside `L_e`.
- **G8.** For `v in L_e`, what remains after removing known masks is
  `z_v = x_v + sum_u (+/-) m_uv` over peers `u in M_v` with `k_uv` not open,
  with the `m_uv` independent and uniform. A mask is two-sided if it enters
  both `z_u` and `z_v` with `u, v in L_e`, and one-sided otherwise. The
  two-sided masks cancel in the sum and form a connected graph on `L_e`. With
  no one-sided mask, `(z_v)` is uniform on the vectors with
  `sum_v z_v = sum_v x_v` (Bonawitz et al., CCS 2017, Lemma 6.1). With one,
  that `z` is uniform and independent, and connectivity makes the whole
  vector uniform with no constraint. Either way the view depends on the
  honest readings at most through `sum_{v in L_e} x_v` in each epoch.

In G8, if those sums are equal in both worlds the view is independent of
`beta`; if they differ in some epoch the challenger discards the guess. `A`
wins with probability exactly `1/2`. ∎

## 7. Consequences

**A returning dropout is not exposed.** If sensor `d` drops in epoch `e`,
`a_{d,e}` is reconstructed and reveals `k_{dv,e}` for that epoch. By G3 these
values are independent of `k_{dv,e'}` for every other epoch. In epoch `e + 1`
sensor `d` deals fresh `a` and `b`, and its input is covered by the theorem
like any other. `returning_dropout_is_not_exposed_by_earlier_recovery`
demonstrates this with a control that would fail if seeds were reused.

**A falsely declared dropout is not exposed.** If `A` holds `y_v` but shows
the roster with `v` as a dropout, `v` is outside `L_e`. Lemma 2 gives `A` at
most `c` shares of `b_v`, and G7 replaces `y_v` by a uniform vector.

**What the adversary chooses, and what that leaks.** Each epoch reveals at
most one sum over at least `t - c >= 2` honest readings. `A` chooses that set
anew in every epoch, so the difference between the sums of two epochs can
isolate a sensor whose reading changes slowly. The definition does not
exclude this and no masking scheme can.

## 8. Integrity provided by this layer

- **A forged or corrupted share is detected.** `accept_release` checks every
  share against the dealer's commitment for that holder, kind, epoch and
  generation. A mismatch rejects the whole release and records a
  `ShareFault` naming the holder. Reconstruction then uses verified shares
  only, checks any share beyond the threshold for consistency with the
  interpolated polynomial, and checks the result against the dealer's
  commitment to the secret.
- **A missing recovery edge is an error.** `unmask` requires a self-mask seed
  for exactly the survivors and a pairwise seed for exactly every
  survivor/dropout edge. Anything else returns `RosterMismatch`.
- **Honest-dealer correctness.** If the dealers of the reconstructed secrets
  are honest and at least `t` survivors release, the aggregator obtains
  exactly the dealt secrets and the released value is exactly the sum of the
  survivors' readings.

Not provided: a malicious sensor can add any offset to the sum through its
own input, through inconsistent shares that make the epoch fail, or, if it
drops, through wrong hints. The first and third bias the sum without
detection. Bounding inputs needs a range proof; the artefact has only the
hardware-attested range check described in `secagg-security-note.md`. A
malicious aggregator can release a wrong sum; the attestation signature
binds it to what it released, not to the truth.

## 9. Limits of this result

- **Not machine checked.** Sections 5 and 6 are a written argument. TLC
  checks Lemma 1 (`UniqueRoster`) and the never-both part of Lemma 2
  (`NeverBoth`) on six profiles of three to six sensors, and refutes six
  mutants. `NoExposure` checks that no single honest input is fully
  unmasked, which follows from Lemma 3 and is weaker than it and than the
  corollary: the model has no notion of a sum of several inputs or of a
  one-sided mask, so the connectivity step is checked by no tool. The model
  covers one epoch.
- **One review.** An independent adversarial read found errors in the first
  draft of the reduction (hops conditioned on events the adversary decides
  later, a circular hop order, an ill-defined admissibility condition) and
  none in the lemmas. Treat the corrected theorem as a claim to be refereed.
- **Configuration is assumed authentic.** `SecAggNode` takes the threshold as
  a constructor argument and the roster from the verified certificate
  directory. Neither is bound into the key-establishment transcript. The
  host sensor state machine does not itself verify the aggregator's
  signature on a roster; its driver (`rounds::SensorRounds`) does. The
  embedded core's state machine accepts only a `VerifiedRoster`, which
  cannot be built without that check. The proof does not rely on the
  signature either way.
- **Two implementations of the sensor.** The rules of section 3 are
  implemented by the host `SecAggNode` and by the allocation-free
  `garudanet_core::SensorSecAgg`. They are tested against each other for
  equal output and equal acceptance (`backend/tests/core_secagg.rs`,
  `fuzz_core_secagg`). No proof connects either to the model.
- **Static corruption.** Sensors are corrupted before setup. Adaptive
  corruption is not analysed. A sensor compromised mid-generation exposes
  its roots and therefore its own pairwise masks for the whole generation.
  There is no forward secrecy within a generation.
- **Random-oracle assumption on Ascon.** A3 is a heuristic, and it treats two
  functions built on one permutation as independent.
- **Echo-tag length.** Tags are 128 bits. A failed quorum can be retried, so
  the adversary may make many online attempts at `2^-128` each.
- **Security level.** ML-KEM-512, Ascon-AEAD128 and 128-bit tags target NIST
  category 1.
- **No composition proof.** The aggregation layer is analysed on its own.
  Its composition with the join, the link layer and the accumulator is not.
- **Side channels and faults** are out of scope, as is traffic analysis: the
  aggregator sees who deals, who submits and who releases.
- **Liveness is not guaranteed.** A malicious aggregator or `n - t + 1`
  silent sensors stop an epoch. The epoch then fails closed.
- **Cost.** At `n = 32` a sensor sends about 7.5 kB per epoch for dealing,
  echoing and releasing, against 16 bytes of readings. See
  `scalability-analysis.md`.

## 10. Traceability

| Rule the proof uses | Code | Test | Model switch and mutant |
| --- | --- | --- | --- |
| Echo one roster per epoch | `SecAggNode::echo` | `node_refuses_a_second_roster_for_one_epoch` | `SingleEcho`; `mutant_echo_twice` |
| Release only with `t` echoes | `SecAggNode::release` | `release_requires_threshold_echoes_and_ignores_forgeries`, `mixed_roster_attack_is_stopped_by_the_echo_quorum` | `EchoQuorum`; `mutant_no_echo_quorum` |
| Only survivors echo and release | `SecAggNode::check_roster` | `roster_must_match_the_set_the_node_masked_against` | `SurvivorsOnly`; `mutant_dropouts_release` |
| Roster names the masked-against set | `SecAggNode::check_roster` | `split_participant_views_cannot_isolate_a_node` | `CheckParticipants`; `mutant_participants_unchecked` |
| `2t > n + c` | `validate_threshold`, `collusion_bound` | `threshold_and_collusion_bounds` | `mutant_threshold_too_low`, `mutant_threshold_too_low_colluding` |
| Mask once per epoch, epochs increase | `SecAggNode::deal`, `SecAggNode::mask` | `replayed_epoch_and_second_mask_are_refused` | `Mask` action |
| Never both secrets of one dealer | `SecAggNode::release`, `UnmaskRelease::decode`, `Aggregator::accept_release` | `release_never_contains_both_secrets_of_one_participant`, `release_for_the_wrong_roster_or_secret_is_refused` | `NeverBoth` |
| Epoch-scoped pairwise seeds | `pair_mask_seed` | `returning_dropout_is_not_exposed_by_earlier_recovery` | abstracted |
| Authenticated pairwise roots | `MaskKeySetup` | `relay_cannot_substitute_an_advertised_key`, `relay_cannot_substitute_a_ciphertext`, `inconsistent_advert_views_are_detected` | abstracted |
| Verified shares | `ShareDeal::verify_released` on arrival, `shamir::ReconstructionPlan` at finalization (`shamir::reconstruct_verified` makes all four checks in one call) | `forged_share_is_rejected_attributed_and_survivable`, `an_inconsistent_dealing_fails_the_epoch_at_finalization`, `inconsistent_dealing_is_rejected` | abstracted |

Reproduce the model results with `scripts/run-secagg-model.sh`.
