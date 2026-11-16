# Secure aggregation: privacy definition and proof

Status of this document: a security definition, a theorem and a proof by
hybrid argument for the aggregation layer in `backend/src/aggregation.rs` and
`backend/src/mask_keys.rs`. The combinatorial core of the proof is also model
checked (`security/tla/GarudaNetSecAgg.tla`). The cryptographic reductions are
written, not machine checked, and have not been externally reviewed. Section 9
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

| # | Assumption | Used for |
| --- | --- | --- |
| A1 | ML-KEM-512 is IND-CCA2 secure. | Secrecy of `r_ij` between honest sensors. One generation key decapsulates several ciphertexts. |
| A2 | ML-DSA-44 and ML-DSA-65 are EUF-CMA secure. | Authenticity of advertised keys and of ciphertext digests. |
| A3 | Ascon-XOF128 with a secret 32-byte key prefix is a PRF; `G` is a PRG on uniform seeds. | Independence of per-epoch keys from the roots and from each other; pseudorandom masks and pads. |
| A4 | Ascon-AEAD128 is IND-CPA and INT-CTXT secure. | Confidentiality and integrity of sealed shares. |
| A5 | Ascon-Hash256 is modelled as a random oracle for commitments, and its 128-bit truncated keyed form is an unforgeable MAC. | Hiding of share and secret commitments; unforgeability of echo tags. |
| A6 | Honest sensors have sound entropy and keep `last_epoch` monotonic across resets. | Freshness of `a_i`, `b_i` and of polynomial coefficients; one-time use of masks. |

## 4. Definition

**Game `SumPriv`.** The challenger runs the setup for all honest sensors with
`A` controlling delivery, then picks a bit `beta`. In each epoch `A` chooses,
for every honest sensor `v`, two readings `x_v^0` and `x_v^1`. Honest sensors
run the epoch on `x_v^beta`. `A` schedules every message and supplies every
value an honest sensor receives. At the end `A` outputs `beta'`.

For an epoch `e`, let `R_e = (P_e, S_e)` be the roster for which some honest
sensor released shares in `e`, if any (Lemma 1 shows it is unique), and let

```text
L_e = (U \ C) intersect S_e    if at least t - c honest sensors released for R_e,
L_e = empty set                otherwise.
```

`A` is admissible if `sum_{v in L_e} x_v^0 = sum_{v in L_e} x_v^1` for every
epoch `e`. The protocol is sum-private if every efficient admissible `A` wins
with probability at most `1/2` plus a negligible amount.

The definition lets `A` pick the readings of honest sensors outside `L_e`
freely and differently in the two worlds. It therefore covers a sensor that
`A` falsely declares a dropout while holding its masked input, and a sensor
that drops in one epoch and returns in the next.

## 5. Structural lemmas

Fix an epoch and write `Hn = U \ C`. An honest sensor that masked did so
against one set `M_v` with `v in M_v` and `|M_v| >= t`.

**Lemma 1 (one roster).** If `2t > n + c`, all honest sensors that release
shares in the epoch release for the same roster.

*Proof.* An honest sensor releases for `R` only after it has echoed `R` and
verified echo tags for `R` from `t - 1` other members of `S`. A tag from an
honest sensor cannot be forged (A5), so at least `t - c` honest sensors,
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

**Corollary (connectivity).** In the graph on `L = Hn intersect S` with an
edge `{u, v}` whenever `k_uv` is hidden and appears in both `y_u` and `y_v`,
the vertices in `E` form a clique and every other vertex is adjacent to `E`.
The graph is connected.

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

**Theorem.** Under A1 to A6, if `2t > n + c` and `n - c >= 2`, the protocol
is sum-private. The advantage of `A` is bounded by the sum of its advantages
against A1 to A5 over all honest pairs and epochs, plus `q / 2^128` for `q`
echo-tag forgery attempts.

*Proof.* A sequence of games, each indistinguishable from the previous one.

- **G0.** The game `SumPriv`.
- **G1.** Abort if an honest sensor accepts an advertised key or a ciphertext
  digest list that the claimed honest sender did not sign. By A2 this happens
  with negligible probability. After G1, for every honest pair the ciphertext
  that `j` decapsulates is the one `i` produced for `ek_j`.
- **G2.** Replace every root `r_ij` between honest sensors by an independent
  uniform string. By A1 the shared secret is indistinguishable from uniform
  given the public key and ciphertext, including under the other
  decapsulations `j` performs, and `r_ij` is derived from it by `F`.
- **G3.** Replace every output of `F` keyed by an honest root, by an
  unreconstructed `a_v`, or expanded by `G` from a seed that stays hidden, by
  independent uniform strings. By A3. Inputs never repeat: labels separate
  the uses, the direction and the epoch are part of the input, and by A6 an
  honest sensor uses each epoch once. From here on, the keys and seeds of one
  epoch are independent of those of every other epoch.
- **G4.** Abort if an honest sensor counts an echo tag attributed to an
  honest sensor that did not echo that roster, or opens a sealed share that
  the honest dealer did not produce. By A5 and A4. Lemmas 1 to 3 now hold in
  every run.
- **G5.** Replace the plaintext of every sealed share pair between honest
  sensors by zeros. By A4. Honest holders still release the true shares when
  the protocol tells them to.
- **G6.** For every honest dealer and each of its two secrets, if the secret
  is not reconstructed (Lemma 2), replace the secret by an independent
  uniform string in every value `A` sees. `A` holds at most `c < t` shares,
  which are independent of the secret by Shamir's theorem, and commitments,
  which are random-oracle outputs on inputs that retain at least 256 bits of
  entropy given those shares (A5). The hint for an honest peer `u` is
  `k_vu XOR pad`; when `a_v` is not reconstructed the pad is a fresh uniform
  string by G3, so the hint is uniform and independent of `k_vu`.
- **G7.** For every honest `v` whose `b_v` is not reconstructed, replace
  `y_v` by a uniform vector. `G(b_v)` is uniform by G3 and G6 and appears
  nowhere else. This covers every honest sensor outside `L_e`, whatever
  reading `A` chose for it in either world.
- **G8.** For the honest sensors in `L_e`, `A` knows `G(b_v)` and every mask
  shared with a corrupt sensor or with a dropout. What remains is
  `z_v = x_v + sum_u (+/-) m_uv`, where the `m_uv` are, by G3, independent
  uniform vectors, one per hidden pairwise seed. A mask that appears in only
  one of `y_u`, `y_v` makes that `z` uniform and independent of everything
  else. The masks that appear in both cancel in the sum and, by the
  corollary, form a connected graph on `L_e`. For a connected graph the
  vector `(z_v)` is uniform on the set of vectors with
  `sum_v z_v = sum_v x_v`: the standard pairwise-masking lemma (Bonawitz et
  al., CCS 2017, Lemma 6.1). Replace `(z_v)` by a uniform vector subject to
  that sum.

In G8 the view of `A` depends on the honest readings only through
`sum_{v in L_e} x_v` for each epoch. Admissibility makes these sums equal in
the two worlds, so `beta` is information-theoretically hidden and `A` wins
with probability exactly `1/2`. ∎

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

**What the adversary chooses.** `A` decides which honest sensors are in
`L_e`. It always has at least `t - c >= 2` members when it is not empty, so
the revealed sum never has a single honest term.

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
  checks Lemmas 1 to 3 as the invariants `UniqueRoster`, `NeverBoth` and
  `NoExposure` on six profiles of three to six sensors with up to two
  colluding, five of them exactly on the bound, and refutes six mutants
  (`security/tla/README.md`). That is exhaustive for those sizes only.
- **No external review.** Treat the theorem as a claim to be refereed.
- **Static corruption.** Sensors are corrupted before setup. Adaptive
  corruption is not analysed. A sensor compromised mid-generation exposes
  its roots and therefore its own pairwise masks for the whole generation.
  There is no forward secrecy within a generation.
- **Random-oracle and PRF assumptions on Ascon.** A3 and A5 are standard
  heuristics for a sponge, not properties proved for Ascon.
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
| Verified shares | `ShareDeal::verify_released`, `shamir::reconstruct_verified` | `forged_share_is_rejected_attributed_and_survivable`, `inconsistent_dealing_is_rejected` | abstracted |

Reproduce the model results with `scripts/run-secagg-model.sh`.
