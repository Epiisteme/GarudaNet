# Classical comparison baseline

This crate measures GarudaNet against the classical constructions it
replaces. **It is not part of the protocol and it is not a fallback.** GarudaNet
has one suite, ML-KEM-512, ML-DSA-44/65 and Ascon, and nothing in the
`backend` or `crates/garudanet-core` trees links a classical primitive. The
crate is its own Cargo workspace with its own lock file, so X25519 and Ed25519
never enter the dependency tree of the GarudaNet workspace.

## What it implements

| Module | Classical counterpart of | What is the same | What differs |
| --- | --- | --- | --- |
| `join` | `garudanet::pqc_join` | The four messages, their encoders, the transcript hash, the key derivation, the confirmation ciphertexts and the order of checks | X25519 for ML-KEM-512, Ed25519 for ML-DSA-44/65 |
| `roots` | `garudanet::mask_keys` | Signed per-generation keys, the root derivation, key confirmation, the type of the result | X25519 for ML-KEM-512, Ed25519 for ML-DSA-44. Diffie-Hellman is non-interactive, so there is no ciphertext, bundle or delivery |
| `secagg` | `garudanet::aggregation` and `protocol` | Ascon-AEAD128, Ascon-XOF128, Shamir sharing over GF(2^8), the threshold, sums in `Z_2^32` | The protocol of Bonawitz et al. (CCS 2017, Figure 4, active adversary): fresh X25519 keys in every aggregation, and a dropout is recovered by reconstructing its private key |

The roots that `roots` yields are `garudanet::aggregation::PairwiseRoots`, and
`tests/classical_roots_drive_garudanet.rs` runs GarudaNet's own rounds on
them. An epoch of GarudaNet therefore costs the same whichever suite agreed
the roots: the post-quantum premium is confined to the join and to key
establishment, and the difference between GarudaNet's epoch and the epoch of
Bonawitz et al. is a difference of design, not of suite.

## What the protocol of Bonawitz et al. does not do

The baseline is the published protocol, not GarudaNet with other primitives.
It does not commit to shares, so a wrong share yields a wrong sum and no error
(`secagg::tests::a_wrong_share_yields_a_wrong_sum_without_an_error`), it names
no faulty dealer, the server signs neither the survivor set nor the result,
and it has no counterpart of GarudaNet's rule that a sensor releases only on a
quorum of pairwise echoes; it uses signatures over the survivor set instead.
A comparison of cost between the two is a comparison between protocols with
different guarantees.

## Choices made in the baseline's favour

Where the paper leaves a choice open, or the build does, and the choice
affects cost, it is made so that the baseline is cheaper:

- a user is not sent its own entry of the key list or of the signature list;
- objects carry a 7-byte or 5-byte header, against 10 bytes of epoch context
  in GarudaNet's objects, and there is no object that opens an epoch;
- a user verifies the signatures of a list in one batch, which costs about
  half of verifying them one by one;
- the server verifies no signature and never computes the public key of a
  private key it reconstructs;
- both classical crates are built with their precomputed tables;
- the classical crates are built without arithmetic overflow checks, as
  their authors ship them, while GarudaNet is measured with the checks its
  workspace ships with. The checks slow the curve arithmetic by about a
  third and GarudaNet's own epoch by a few percent.

One choice goes the other way and is kept because it is like for like.
`roots` sends the same key-confirmation message as GarudaNet, 41 bytes per
pair. A classical design could omit it, and it is most of what a sensor
transmits in the classical establishment.

## What the epoch measurement leaves out

The epoch is measured at the level of protocol objects, each passing through
its wire encoding. The link that carries the objects in frames is left out on
both sides, because it is the same link. It is not free and it is not the
same amount of work, since GarudaNet sends more frames. The program
therefore measures it apart: the cost to a sensor of sealing its uplink
frames and opening its downlink frames, for the object sizes of each side.

GarudaNet's epoch runs on pairwise roots that were established earlier. The
baseline agrees its keys inside every epoch. The program measures
establishment apart, so the amortised cost can be computed for any rekey
interval.

## Running it

```sh
cargo test                                  # 31 tests
cargo run --release --bin garudanet-baseline > run.json
```

The program measures, in one process and alternating the two sides
repetition by repetition: the primitives, the join (with fresh identities in
every repetition, because the running time of ML-DSA signing depends on the
key), key establishment at 8, 16 and 32 sensors, and an aggregation epoch at
8, 16 and 32 sensors with every sensor present and with as many dropouts as
the threshold allows.

It measures GarudaNet's join and key establishment twice: with the
authority's ML-DSA-65 signatures and signed generation keys, and with
certificates certified in a Merkle batch of 1,024 and generation keys
committed for 256 generations (`security/merkle-certificates.md`). In the
second form the batch is filled with other certificates so that a proof is as
long as in a deployment of that size, every repetition of key establishment
is the next generation, because a finished one has destroyed its key, and
the trees, chains and certificates are built outside the timers. It also
times what a device spends checking the certificates of its cluster, what a
sensor spends once computing its committed keys, and what it spends
computing a path from its stored leaves.

`garudanet-baseline --cluster` measures a batch laid out by cluster apart
and in seconds: the join under the cluster's anchor against the join under
the batch's, and the bytes and checking time of a 32-sensor cluster's
certificates in four forms.

What these measurements leave out: a sensor with committed keys generates
each key twice, once when it computes its commitment and once when the
generation comes, and only the second is inside the establishment timer;
the host keeps the whole key tree, so the path is read and not computed
inside that timer; and no figure includes the signed anchor of a later
batch, 3,348 bytes and one ML-DSA-65 verification per device and batch. It writes
raw samples in nanoseconds and exact object sizes, and computes no statistic.
Frame counts and bytes on the air apply GarudaNet's framing rule
(`garudanet::transport::framed_len`) to the objects of both sides.

All of it is host evidence. Nothing here was measured on a microcontroller
or a radio.

## Dependencies

`x25519-dalek` 2.0.1 and `ed25519-dalek` 2.2.0 (with `merlin` 3.0.0 for batch
verification) over `curve25519-dalek` 4.1.3, pinned in this directory's
`Cargo.lock`. Every crate the baseline shares with
the GarudaNet workspace is locked at the version the workspace locks.
