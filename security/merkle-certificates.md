# Hash-based certificates and committed generation keys

This note describes two mechanisms that replace ML-DSA signatures by Merkle
inclusion proofs over Ascon-Hash256, where they apply, what they rely on, and
what they give up. Both are optional and both are chosen by the provisioning
authority, never on the air.

## Why

Nine tenths of the bytes of a join are ML-DSA keys and signatures, and a
sensor that establishes pairwise mask keys with 31 peers receives 31
ML-DSA-44 signatures of 2,420 bytes each. Two of the signatures in a join and
one of the two a sensor makes in key establishment authenticate something
that is fixed before the network is deployed: the certificates of the
devices, and the fact that a key belongs to a sensor. A sensor network is a
closed world, so the authority can commit to all of it at once.

## The tree

`backend/src/merkle.rs` (host, builds and verifies) and
`crates/garudanet-core/src/merkle.rs` (embedded core, verifies only).

- A complete binary tree of a fixed height `h`, `1 <= h <= 16`, over
  Ascon-Hash256. Unused positions hold `H("EPICWSN-v1/merkle-void")`.
- A leaf is `H("EPICWSN-v1/merkle-leaf" || content)` and an interior node is
  `H("EPICWSN-v1/merkle-node" || left || right)`. The labels have the same
  length and differ, so no leaf content hashes like a node and no node like a
  leaf or a void.
- A verifier knows the height. A path has exactly `h` siblings of 32 bytes,
  and the position of the leaf says, level by level, on which side the
  sibling goes. A path of another length is refused before any hashing.

## Certificates

The authority hashes the certificates of a batch into one tree
(`issue_merkle_certificates`). The leaf content is exactly what the authority
signs in the signature form, `DeviceCertificate::signing_bytes`: the label,
identifier, role, validity window, the identity key with its length, and the
key commitment if there is one. The field that held the authority's
signature holds the proof: the position of the leaf, two bytes, and the path.

A device is provisioned with a `MerkleAnchor`, the height and the root, 33
bytes, where it was provisioned with the authority's ML-DSA-65 key, 1,952
bytes. `MerkleAnchor` implements the interface of an authority verifying key,
so the join, the peer directory and the validity, role and revocation checks
are the code that was there before; they are applied in the same order.

| At a batch of 1,024 (`h = 10`) | Signed | Proof |
| --- | ---: | ---: |
| Authority's evidence in a certificate | 3,309 B | 322 B |
| Sensor certificate | 4,636 B | 1,649 B |
| Gateway certificate | 5,276 B | 2,289 B |
| Join, four messages | 17,351 B | 11,377 B |
| What the device stores to judge certificates | 1,952 B | 33 B |

With a key commitment the sensor certificate and the join are 37 bytes
longer.

What a device accepts follows from what it holds. One that holds an anchor
accepts a proof of that anchor's height against that root and nothing else;
one that holds the authority's key accepts a signature and nothing else. In
the core this is the `Authority` enum of `JoinTrust`. Nothing in a message
selects between them.

### What this relies on

- Second-preimage and collision resistance of Ascon-Hash256. A forged
  certificate is a second preimage of a leaf or a node of the tree. A
  collision between two leaf contents needs the forger to place one of them
  in a batch, which the authority's enrolment procedure must not allow for
  content it has not checked.
- The anchor reaching the device intact, as the authority's key had to.

After a batch is issued the authority holds nothing that can make another
certificate verify against its anchor. A stolen authority key cannot mint a
device into an existing batch, which it can under signatures.

### What this gives up

- **A batch is fixed.** A device added later belongs to a later batch. Its
  anchor reaches the devices in a `SignedAnchor`: the batch number and the
  anchor under one ML-DSA-65 signature of the authority, 3,348 bytes
  (`verify_signed_anchor` in the core). A device holds the anchors of the
  batches it accepts (`MerkleAnchors` on the host, a slice in the core's
  `Authority`) and a certificate is accepted under any of them. A device
  that accepts signed anchors keeps the authority's key and is again exposed
  to its theft, for future batches. The batch number names a batch and
  orders nothing: a signed anchor stays a valid statement, and a batch is
  withdrawn by removing its anchor from the devices and by the validity of
  its certificates. How signed anchors are distributed is left to the
  deployment.
- **Revocation is by list, and the list is by device identifier.** A proof
  never expires on its own; the certificate's validity window and the
  revocation list are what they were. Where clusters of a batch number
  their sensors alike, an identifier names one device only within a
  cluster, so a list is kept per cluster and a device revoked in one
  cluster is not thereby refused by a device that judges by the batch's
  anchor in another. Devices that judge by their cluster's anchor do not
  meet the other cluster's certificates at all.
- **No transparency.** Unlike the Merkle tree certificates being specified
  for the web PKI, there is no public log and no cosigner. The tree is a
  compression of the authority's signatures, not an audit mechanism.

## Batches laid out by cluster

A cluster's devices, its sensors and their gateway, talk to each other and
to no other device of the batch. `issue_clustered_certificates` therefore
places each cluster in one aligned subtree of the batch's tree, of a height
`c` lower than the tree's: 6 for up to 63 sensors and a gateway. Every
certificate still carries its whole proof under the batch's anchor. A
cluster names a device once; two clusters may use the same identifiers, as
they must when each numbers its sensors from 1 to 64.

The height `c` is provisioned with the anchor and is trusted as the anchor
is. Nothing in a certificate or a proof states it, and any height below the
tree's yields the anchor of a real aligned subtree: a device configured
with a larger height than the batch was laid out with holds an anchor that
spans several clusters and binds to none.

- **The anchor of a cluster.** The first `c` siblings of a device's own
  proof lead from its leaf to the root of its cluster's subtree. A device
  verifies its own certificate under the batch's anchor and keeps that
  subtree's root and height as its cluster anchor
  (`MerkleAnchor::cluster_anchor`; `CertificateView::cluster_anchor` in the
  core). It is an anchor like any other: the same verification code runs
  against it.
- **Cluster proofs.** Under the cluster's anchor a certificate needs its
  position in the subtree and `c` siblings (`cluster_proof` cuts them out
  of a whole proof): 194 bytes at `c = 6` against 322. The join is 11,158
  bytes against 11,414.
- **A cluster given whole.** A sensor that is given every leaf of its
  cluster's subtree, its peers' certificates and the bare leaf digest of
  the gateway and of any device that is not a member, recomputes the
  subtree's root and compares it with its cluster anchor
  (`PeerDirectory::verified_cluster` on the host). No certificate then needs
  a proof. The core provides the parts and not the whole: `SubtreeRoot`
  computes the root one leaf at a time in memory proportional to the
  height, `CertificateView::leaf` gives a certificate's leaf and
  `CertificateView::check_policy` its role, validity and revocation; the
  integrator pushes the leaves, compares the root with the cluster anchor
  and applies the policy check, and a test runs that procedure against the
  host on three inputs that must be accepted and ten that must not. The certificates of 32
  sensors and the leaf of their gateway are 43,680 bytes this way, against
  53,952 bytes for the sensors' certificates with whole proofs and 149,536
  with signatures. The roster is the certificates given: whoever supplies
  the leaves can leave a member out by giving its bare leaf, as it can
  under any form by withholding a certificate, and cannot add a device the
  authority did not certify in the cluster. An expired or revoked sensor
  is given as a bare leaf.
- **Cluster binding.** A certificate of another cluster of the same batch
  does not verify under a cluster's anchor, provided the device holds the
  height the batch was laid out with. Certificates carry no cluster field,
  so under the batch's anchor, as under the authority's signature, any
  device of the batch with the right role is accepted, and two clusters'
  sensors with the same identifier cannot be told apart; a device that
  judges by its cluster's anchor accepts its own cluster only. A device
  that must accept more holds more anchors.

So that sensors which hold a peer's certificate in different forms agree,
the digest of a certificate in the key-establishment transcript now covers
what the authority certified and not the evidence. This changes that
transcript for every form, the signed one included, and no byte on the
wire; a sensor at an earlier commit and one at this commit fail key
confirmation with each other. What the evidence carried into the transcript
and the certified bytes do not is where and by whom a certificate was
certified: two sensors that accepted the same certified bytes under
different anchors, or one under an anchor and one under a signature, now
derive the same transcript. Each still verified the certificate itself.

What this does not change: how a sensor obtains its peers' certificates is
still outside the protocol, so the saving in a cluster given whole is a
saving in what a deployment must deliver, not in a measured exchange. The
gain in the join is 256 bytes, two percent, and no time. The layout is
fixed with the batch: a device moved to another cluster needs a
certificate in a later batch, and its earlier certificate stays valid
under its earlier cluster's anchor until it expires or the device is
revoked. The symbolic model does not cover cluster anchors.

An independent AI-assisted review of the first version of this addition
found no input that makes a cluster anchor or a cluster given whole accept
what the authority did not certify, and no difference between host and core
in 180 derived anchors, 518 subtree roots and 140 digests and leaves, apart
from a subtree with no leaf at all, which the host refused and now accepts
as the core does. It found that device identifiers had to be unique in the
whole batch while members are numbered 1 to 64, so that a batch of several
clusters could not be used for key establishment; identifiers are now
unique per cluster. It found three checks of a cluster given whole with no
test, that the core lacked the policy check the host applies, statements in
this note that held only for a correctly configured height, and timers in
the measurement that included copying the certificates. These are
corrected. The corrections have not been reviewed a second time.

## Committed generation keys

In pairwise mask-key establishment each sensor advertises an ML-KEM-512 key
for the generation, and the sensor with the lower identifier of each pair
encapsulates to the other's key. The advertisement was signed with the
sensor's ML-DSA-44 identity. That signature tells a peer one thing: this key
belongs to that sensor for this generation.

A sensor can settle that when it is provisioned. `CommittedMaskKeys`
(`backend/src/mask_keys.rs`) holds its keys for `2^h` consecutive
generations:

- a chain of seeds, `s[0]` drawn at random and
  `s[i+1] = KDF(s[i], "mask-key-ratchet")`;
- the key of the generation at position `i` is FIPS 203 key generation on
  the 64 bytes `KDF(s[i], "mask-key-generation")`;
- the leaf at position `i` is
  `H("EPICWSN-v1/merkle-leaf" || "EPICWSN-v1/mask-key-leaf" || sensor || generation || public key)`;
- the certificate carries the `KeyCommitment`: first generation, height and
  root, 37 bytes, as part of what the authority certifies and of the join
  transcript.

The advertisement then carries, in the field that held the signature, a
16-byte value drawn for the attempt and the key's path, `16 + 32 h` bytes:
272 bytes for 256 generations against 2,420. A peer recomputes the root from
the advertised key, the sender's identifier and the generation, with `h + 1`
hashes, in place of an ML-DSA-44 verification.

The certificate a peer holds for the sender decides which check it applies.
If it carries a commitment, the field must be a path under it; a key the
sensor signs, even its own committed key, is refused. If it carries none,
the field must be a signature. A cluster may hold both kinds of sensor. In
the core the commitment reaches the state machine through
`PeerDirectory::key_commitment`, which has no default: a directory must say
for every member whether its certificate commits.

The signature a sensor makes over the digests of its ciphertexts is
unchanged. It authenticates the encapsulating sensor to the decapsulating
one, which a commitment to a key the sensor does not use in that pair cannot
do. So a sensor makes one ML-DSA-44 signature per generation where it made
two, and verifies one per lower-numbered peer where it verified one per peer
and one more per lower-numbered peer.

### Freshness of an attempt

A newly drawn key makes an attempt fresh: a bundle signed against the keys
of an earlier attempt fails against the new ones. A committed key is the
same in every attempt of its generation, and an independent review of the
first version of this code showed the consequence. A relay could replay to
a committed sensor the advertisement and the bundle its peer had sent in an
abandoned attempt; the sensor accepted them, completed on its own and
retired the generation.

The value drawn for the attempt closes this. It is part of what the digest
of the advertised set holds for a committed sensor, and every bundle
signature covers that digest as its signer saw it. A bundle from an earlier
attempt covers the recipient's earlier value and is refused. The value
itself is not authenticated when an advertisement is accepted and need not
be: a relay that changes it makes the two ends disagree on the digest, which
fails as a withheld message does.

### Forward secrecy

A sensor keeps one seed. When a generation's roots are established, the
generation key is destroyed and the seed is replaced by its successor
(`CommittedMaskKeys::retire`; in the core, `MaskKeyStore::retire_mask_key`,
which `SensorMaskKeys::finish` calls after the key is erased and before the
roots are committed, followed by `mask_key_retired`, without which no root
is committed). From then on the sensor holds nothing from which that
generation's key can be rebuilt. `finish_committed` on the host takes the
chain the key came from and no other, and of several establishments begun
for one generation one finishes.

The key of a generation can be rebuilt until the sensor finishes that
generation or begins a later one. That is longer than with a fresh key in
one case: a sensor that abandoned an establishment its peers completed
keeps the seed, and a capture before it next begins yields the key those
peers encapsulated to.

### What this gives up

- **No recovery after exposure of the seed.** Whoever copies the seed once
  can compute every later key of the window, and can therefore decapsulate
  what lower-numbered peers send that sensor until its certificate is
  replaced. With a fresh key per generation, an intruder who only reads
  state and then leaves loses that ability at the next generation. A sensor
  known to have been exposed needs a new certificate in both designs, because
  its identity key is exposed as well; the difference is the case that goes
  unnoticed. Whoever computes the chain from its first seed holds every key,
  so a sensor computes its own chain and presents the commitment.
- **A window that an active relay can use up.** After `2^h` generations the
  sensor needs a certificate with a new commitment. If a generation lasts
  one rekey interval, by default 1,024 epochs of 300 seconds or about three
  and a half days, 256 generations last about two and a half years. But a
  generation that some sensors finished cannot be run again by them, so a
  relay that lets some sensors complete and stops the rest, by withholding
  one confirmation, costs the cluster a generation each time. With fresh
  keys such a relay only denies service while it acts; here it can exhaust
  the window, and a sensor whose window is exhausted cannot fall back to a
  signed key and blocks establishment for its cluster until it is
  re-certified. A larger tree costs 32 bytes of path per doubling.
- **Work and storage at provisioning.** `2^h` ML-KEM key generations, done
  once, and the leaves of the tree, `32 * 2^h` bytes of public data (8 KiB
  for 256 generations), from which a path is recomputed with `2^h - 1`
  hashes, or the whole tree for twice the storage and no hashing. Each key
  is generated a second time when its generation comes.
- **More decapsulations under one key.** One key answers every attempt of a
  generation, so a malicious lower-numbered member working with the relay
  obtains a decapsulation, with the confirmation tag as its output, per
  attempt and not one in all. ML-KEM is IND-CCA2 secure and this is within
  its model; it is more material for an attacker who measures the device.
- **One certificate per device.** The check a peer applies follows from the
  certificate it holds. A sensor re-certified with a commitment must not
  keep an older valid certificate without one, since revocation is by
  device and cannot tell them apart; the authority gives the earlier one a
  validity that has ended.
- **The generation number is configuration.** Asking the chain for a
  generation moves it there and destroys the seeds it passes. The number
  must come from the device's own configuration and never from the relay.

## Evidence and its limits

- Host and core are separate implementations. `backend/tests/core_join.rs`
  runs the core's join against the host gateway under an anchor and checks
  that both hash the same transcript, commitment included, and that the core
  accepts a signed anchor as the host does. `backend/tests/core_mask_keys.rs`
  establishes roots among core and host sensors with committed keys, alone
  and mixed with signing sensors, and runs aggregation epochs on them.
- `security/model/garudanet_merkle.spthy` proves the join's authentication,
  injectivity and secrecy lemmas under an anchor, against an attacker that
  owns a certificate of the same batch, with no exception for a compromised
  authority. Key establishment is not in the symbolic models, with signed
  keys or with committed ones.
- `baseline/` measures the join and key establishment in both forms in one
  process.
- An independent AI-assisted review of the first version found no forged
  acceptance and no difference between host and core in about 25,000 random
  and mutated certificates, proofs, anchors, commitments and
  advertisements. It found the replay described above, that the core
  committed roots without checking that the key had been retired, that the
  host's finish accepted another chain of the same sensor and a second
  establishment of a retired generation, a panic on an oversized path
  reported by a key store, an issuer that certified commitments no device
  could decode, a timing asymmetry in the measurement, and 25 of 70 seeded
  faults that the tests did not catch. All were corrected before any figure
  was taken: 20 of the 25 now have a test, and the other five were redundant
  checks that no test can distinguish, of which one was removed, one folded
  into shared code and three remain. The
  join transcript now frames the authority's evidence by its length, which
  the review had noted as an ambiguity that fixed lengths alone kept
  harmless. The corrections themselves have not been reviewed a second
  time.
- No fuzz campaign has run on this code. The existing targets reach the new
  certificate parsing through the join decoders; none exercises a proof or a
  path with structured input.
- Nothing here has run on a microcontroller. Ascon-Hash256 absorbs eight
  bytes per permutation, so hashing a 1.3-kilobyte certificate is not free;
  the cost relative to an ML-DSA verification on a constrained core has not
  been measured.
- The design has not been reviewed outside the project.

## Code map

| What | Host | Core |
| --- | --- | --- |
| Tree, anchor, proof verification | `merkle::{MerkleTree, MerkleAnchor, root_from_path}` | `MerkleAnchor::verify`, `merkle_root_from_path` |
| Issuing a batch | `merkle::issue_merkle_certificates` | none: a sensor does not issue |
| Later batches | `merkle::SignedAnchor` | `verify_signed_anchor` |
| Certificate with commitment | `join::DeviceCertificate::key_commitment` | `CertificateView::key_commitment` |
| What a device trusts | the verifier passed to the join | `Authority` in `JoinTrust` |
| Several batches | `merkle::MerkleAnchors` | `Authority::Merkle(&[MerkleAnchor])` |
| Layout by cluster | `merkle::issue_clustered_certificates`, `MerkleAnchor::cluster_anchor`, `cluster_proof` | `MerkleAnchor::cluster_anchor`, `CertificateView::cluster_anchor` |
| A cluster given whole | `mask_keys::PeerDirectory::verified_cluster`, `merkle::subtree_root` | `SubtreeRoot`, `CertificateView::{leaf, digest}` |
| Committed keys | `mask_keys::CommittedMaskKeys` (`resume`, `state`), `begin_committed`, `finish_committed` | `MaskKeyStore::{mask_key_nonce, mask_key_path, retire_mask_key, mask_key_retired}`, `PeerDirectory::key_commitment` |
| Checking an advertised key | `merkle::KeyCommitment::verify` | `KeyCommitment::verify` |

## Second review of the corrections

A second AI-assisted review, in a session that was not given the author's
conclusions, read the corrections above at commit `1e5830c`. It found no
forged acceptance and no difference between host and core: the replay of an
abandoned attempt is refused in 160 combinations of roster, committed and
signing sensors and victim when the value drawn for the attempt is fresh,
and transcripts, digests and leaves agree between the two implementations
for every certificate form it tried. It found the following, corrected in
the commit after `1e5830c`.

- **A stale establishment kept its key.** On the host an establishment
  holds a generation key of its own. One begun earlier could still
  decapsulate after a later one had finished and retired the generation,
  and a chain restored from the same state passed for the original, so
  that finishing retired the copy and left the original able to rebuild
  the key. An establishment now works only while it is the last one begun
  on its chain and its generation is not retired, and it finishes only
  with the chain instance it was begun on.
- **The core took "committed" from the directory alone.** A store that held
  committed keys under a directory reporting no commitment signed its
  committed key and finished without retiring it. The store now states
  whether it holds committed keys (`MaskKeyStore::commits_mask_keys`) and
  `begin` refuses a store and a certificate that disagree.
- **A restored chain was not checked.** `CommittedMaskKeys::resume` accepted
  any seed at any position. It now requires the seed to be the one the
  leaf at its position was made from, and `begin_committed` checks its own
  advertisement as the core does.
- **The value drawn for an attempt.** The protection against a replayed
  attempt is exactly as good as that value is fresh, and the state machine
  cannot test freshness. A value of zeros is now refused. A random source
  that repeats after a reset reopens the replay; the health-tested source
  is a platform assumption, and this is where it is load-bearing.
- **Tests.** The framing of the evidence in the join transcript, the
  refusing defaults of the key-store methods, and the duplicate-identifier
  check of a cluster given whole had no test that could tell them from
  their absence. They have now.

Left as stated limitations: revocation where identifiers repeat (above);
a store whose commit is not all or none can expose roots while `finish`
reports an error, which is a fault of the store; and the host hashes the
ML-KEM ciphertext into the join transcript without a length, which is
unambiguous only because that length is fixed.

A device persists the chain's state after `finish_committed` and before it
uses the roots, so that the seed of the finished generation does not
outlive it in storage.

