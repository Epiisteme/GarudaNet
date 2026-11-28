# GarudaNet embedded integration

`crates/garudanet-core` is an allocation-free `#![no_std]` crate. Its limits
are compile-time constants: 64 members, 8 dimensions, 32 fragments, 64 bytes
per fragment, and 128 bytes per radio frame. The crate contains no allocator,
filesystem, `Vec`, or map dependency. It depends on three crates, each
without default features: `ascon-hash` for digests, key derivation and mask
expansion, `ascon-aead` for sealing share pairs in place, and `zeroize`.

## Sensor-side join

`src/join.rs` runs the sensor side of the M1-M4 join with fixed buffers.

| Object | Bytes | Where it lives |
| --- | ---: | --- |
| M1 join request | 5,475 | written straight into the transmit buffer |
| M2 join response | 9,374 | `JoinObjectBuffer`, 147 fragments of 64 bytes |
| M3 join confirmation | 2,459 | caller-supplied output buffer |
| M4 roster acknowledgement | 43 | one fragment |

`ObjectBuffer` reassembles fragments in any order, tolerates exact
duplicates, rejects conflicting ones, and releases the object only after its
Ascon-Hash256 digest matches. `JoinResponseView` and `CertificateView` parse
M2 in place. `SensorJoin` verifies the gateway certificate and the transcript
signature before it uses the ML-KEM key, erases that key through
`decapsulate_derive_and_erase` before it produces any byte of M3, and erases
every key it created on any failure. Static RAM for one join is under 16 kB:
the M2 buffer, the M3 buffer and about 1 kB of state. The ML-DSA and ML-KEM
working memory of the cryptographic library is additional.

The application implements `JoinSignatures` for ML-DSA verification and
signing. A message is passed as ordered parts, so a port can stream it into
the hash without assembling it.

`backend/tests/core_join.rs` runs this state machine against the unmodified
host gateway, with host adapters standing in for the key store and the
signature service. It is evidence that the logic, the wire formats and the
buffer sizes are right. It is not a measurement on a microcontroller: the
crate has been checked for a target without `std` but not built or run on
Cortex-M hardware.

```sh
cargo test -p garudanet --test core_join
cargo check -p garudanet-core --target thumbv7em-none-eabihf
cargo check -p garudanet-core --target wasm32-unknown-unknown
```

## Sensor-side mask-key establishment

`src/mask_keys.rs` runs the sensor side of pairwise root establishment for
one generation. `SensorMaskKeys<M>` holds no secret: the ML-KEM key, the
shared secrets and the roots stay behind `MaskKeyStore`, and the verified
keys and certificate digests of the peers come from `PeerDirectory`.

A sensor whose certificate commits its generation keys
(`security/merkle-certificates.md`) advertises its key with an inclusion path
and no signature. Its store rebuilds the committed key of the generation in
`generate_mask_key`, draws a 16-byte value for the attempt in
`mask_key_nonce`, returns the path in `mask_key_path` and replaces the chain
seed by its successor in `retire_mask_key`, which `finish` calls after the
key is erased and before the roots are committed; `finish` commits no root
until `mask_key_retired` holds. The defaults of these four methods refuse,
so a store without them cannot serve a committed sensor. `PeerDirectory`
must report each peer's commitment through `key_commitment`. Such an
advertisement is `825 + 32 h` bytes for a tree of height `h`, 1,081 bytes
for 256 generations. The sizes below are those of signed keys.

| Object | Bytes | Where it lives |
| --- | ---: | --- |
| own advertisement | 3,229 | caller buffer |
| peer advertisement | 3,229 each | processed one at a time, not kept |
| bundle to `k` higher peers | 2,430 + 770 k | caller buffer; 26,300 for sensor 1 of 32 |
| delivery from a lower peer | 3,200 + 34 k | processed in place; at most 5,342 |
| confirmation | 41 | caller buffer |

Advertisements arrive in any order. For a higher-numbered peer the sensor
verifies the signature, encapsulates at once, writes the ciphertext into
that peer's slot of the bundle and keeps a 32-byte digest of the key. The
800-byte keys of 31 peers, 24.8 kB, are never stored. When the last peer
has advertised the sensor computes the digest of the whole set, stages the
roots it encapsulated for and signs the bundle. A relay cannot shrink the
roster by withholding an advertisement or a ciphertext: nothing is derived
before the set is complete, and a root stays *staged* behind the store,
usable for key confirmation only, until `finish`. `finish` requires a root
with every peer and a confirmation for every root the sensor encapsulated,
destroys the generation key, checks that it is gone, and only then commits
the roots. Until that moment `PairwiseRoots::peers` of the store is empty
and no aggregation round can start.

A refused object leaves the state machine as it was, and a delivery that
failed inside the store can be offered again. A failure of the store or the
signature service while the bundle is completed is fatal for the
generation: every later call is refused until `abort`, which destroys the
staged roots and the generation key. The state machine holds no secret. A
device that resets mid-establishment finds no committed root, and the next
`begin` discards what was staged. A state machine acts only on the attempt
it began: once another `begin` has run on the same store, the earlier one
can neither commit nor destroy what is behind it. `finish` also checks that
the store ends up with a root for every peer and no other.

The state machine is about 3.2 kB at `M = 32`. The bundle buffer dominates:
the sensor with the lowest identifier needs 26.3 kB for it, the largest
object any sensor builds, and the need falls by 770 bytes per position in
the roster. Establishment runs once per mask-key generation.

`backend/tests/core_mask_keys.rs` establishes roots between core sensors and
host sensors with ML-KEM-512 and ML-DSA-44 under PA-issued certificates and
then runs aggregation epochs on them, which succeed only if both
implementations derived the same root for every pair. `fuzz_core_mask_keys`
checks the core's verdict on advertisement sets against the host's, and
then runs the ciphertext and confirmation steps against host peers: the
core must accept exactly the unmodified objects, only on the same view of
the advertised keys, and expose no root before `finish`.

```sh
cargo test -p garudanet --test core_mask_keys
```

## Sensor-side aggregation rounds

Three modules run the sensor side of an aggregation epoch without
allocation.

- `src/secagg.rs`: `SensorSecAgg<M>` is the round state machine for member
  identifiers up to `M`. It deals the two epoch secrets, stores the share
  pairs addressed to it, masks one reading, echoes one survivor roster and
  releases one share per participant. It enforces the same rules as the host
  `SecAggNode`: one deal and one mask per epoch, one echoed roster, one
  release, and no release without `threshold - 1` valid echoes.
- `src/link.rs`: `LinkSender` and `LinkReceiver<N>` carry objects in
  authenticated fragments. A frame is at most 97 bytes: 12 of header, 5 of
  fragment header, up to 64 of object, 16 of tag.
- `src/rounds.rs`: `SensorRounds<M, N>` joins the two. The firmware feeds it
  every downlink frame. When a frame completes an object it runs the round
  step and writes the answer into a caller buffer, which the firmware then
  sends fragment by fragment.

| Downlink object | Bytes at n = 32 | Round step | Uplink object | Bytes at n = 32 |
| --- | ---: | --- | --- | ---: |
| epoch advertisement | 10 | deal fresh epoch secrets | share deal | 5,723 |
| participants and share deliveries | 4,844 | store shares, mask a reading | masked input | 49 |
| signed survivor roster | 3,337 | verify signature, echo | roster echoes | 620 |
| relayed echoes | 620 | check quorum, release shares | share release | 1,165 |

Objects are read from and written to buffers the caller owns. The deal is
built in place: both shares of a pair are written into their slot of the
output and sealed there, so no second copy exists. On any failure the output
is zeroed and the epoch is spent.

Static memory for the rounds, from `size_of` on a host:

| n | driver with reassembly buffer | root table | reply buffer | two radio frames | total |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 5,232 | 528 | 2,843 | 272 | 8,875 |
| 32 | 8,280 | 1,040 | 5,723 | 272 | 15,315 |
| 64 | 16,344 | 2,064 | 11,483 | 272 | 30,163 |

The driver holds one share pair per member (64 bytes each), `M` rows of
32-byte dealing scratch and the reassembly buffer for the largest downlink
object. The reply buffer holds the largest uplink object, the share deal.
The working memory of the Ascon and ML-DSA implementations is additional.
The join and the rounds never run at the same time, so a firmware need not
hold the join's 12.9 kB and these buffers together.

Four boundaries stay with the application.

- **Link keys.** Frames are sealed and opened through `ProtectedKeyStore`
  with the uplink and downlink handles the join returned.
- **Pairwise roots.** `PairwiseRoots` exposes one operation, a keyed
  derivation, so a root never leaves its store. `RootTable<M>` is a software
  implementation. A port with a secure partition implements the trait over
  its own storage. What the state machine derives from a root is scoped to
  one epoch: a mask seed, a share-wrap key, an echo key.
- **The roster signature.** `VerifiedRoster` can only be built by verifying
  the gateway's ML-DSA-65 signature through `JoinSignatures`, so the state
  machine never sees an unsigned roster.

- **The epoch counter.** The driver calls `MonotonicStorage::advance_epoch`
  before it draws a secret or seals a frame for a new epoch, and refuses an
  advertisement at or below the stored epoch. The host gateway and the host
  sensor do the same through `rounds::EpochStore`.

The sender numbers its frames from 1 in every epoch and keeps that counter
in RAM. After a reset the firmware rebuilds the state machine with
`SensorSecAgg::resume` from the stored epoch. The sensor then refuses the
frames of the epoch it had started and stays silent until the next one,
which is what keeps masks and nonces single-use. A driver also refuses any
round object of an epoch it did not deal in, so a sensor that misses an
advertisement takes no part in that epoch.

`backend/tests/core_secagg.rs` runs these modules against the unmodified
host gateway and host sensors. It compares the core's four uplink objects
with the host sensor's byte for byte, runs clusters of core sensors and
mixed clusters through epochs with dropouts, and checks the release rules
against a gateway that signs two rosters. `fuzz_core_secagg` and `fuzz_link`
check the core against the host on arbitrary input.

```sh
cargo test -p garudanet --test core_secagg
```

What this does not show:

- The crate has been built for a target without `std`
  (`wasm32-unknown-unknown`). It has not been built for or run on Cortex-M
  hardware, and no cycle, stack or energy figure exists for the rounds.
- The frames have not crossed a radio. The link provides the mechanism for
  retransmission, a fresh sequence number per attempt. It has no
  acknowledgement or timer policy; that belongs to the firmware.
- The replay window is 64 frames wide. A fragment that arrives more than 64
  frames late is refused and must be sent again.
- The driver skips a share delivery that fails to open or to match its
  commitment, and reports the dealers whose pairs it does not hold in an
  8-byte bitmap after its masked input. The gateway cannot check a
  complaint; it counts them. `Aggregator::suspect_dealers` names a dealer
  reported by more holders than may be faulty, `suspect_holders` a holder
  that reports more dealers than that, and a lone complaint names nobody.
- Epoch numbers come from the gateway and the counter only moves forward.
  A gateway can therefore use up a sensor's counter. The gateway controls
  liveness in any case; this adds that the damage outlasts a rekey.
- A signed roster that fails verification uses up the roster of that epoch
  for the sensor: the link delivers one object of each kind per epoch.
- The objects of mask-key establishment are authenticated end to end
  (advertisements and bundles by signature, confirmations by a tag under
  the pairwise root) but are not
  carried on the framed link in this repository; the tests hand them over
  as bytes.

The application supplies implementations of `Radio`, `RawEntropy`,
`AtomicSlots`, `MonotonicStorage`, `ProtectedKeyStore`,
`ProtectedKemStore`,
`SecureDebugLifecycle`, `FaultMonitor`, `RemoteAttestor`, and `TraceTrigger`.
Key operations use
opaque handles so an MPU/TrustZone service or secure element never returns root
or epoch keys to unprivileged protocol memory. `HealthTestedTrng` applies
continuous repetition and adaptive bit-count tests before entropy is consumed.

`ProtectedKemStore` generates ML-KEM-512 keys inside the protected boundary,
exports only the 800-byte public key, and returns opaque uplink/downlink key
handles after decapsulation and transcript-bound derivation. Embedded join code
must call `decapsulate_derive_and_erase`; it erases and verifies the ephemeral
handle on both success and failure before M3 may be transmitted.

## Zephyr

Build `garudanet-core` with `--features zephyr`. A Zephyr application owns the
small unsafe C-ABI shim and implements the safe Rust traits using:

- `ieee802154_radio_api` or OpenThread for frames;
- `sys_csrand_get` plus the SoC TRNG driver for `RawEntropy`;
- PSA Protected Storage or an MCUboot-managed flash partition for A/B slots;
- TF-M Protected Storage/Crypto for opaque key handles on Cortex-M33;
- MCUboot image confirmation and security counters for update rollback floors.

## RIOT

Build with `--features riot`. The RIOT application implements the same traits
using GNRC/IEEE 802.15.4, `random_bytes`, periph flash, and a board-specific
secure-element or TrustZone service. The Rust core remains RTOS-independent.

No host adapter is accepted as hardware evidence. Hardware implementations must
demonstrate that monotonic values survive erase/reset and that key-erasure
status is sampled after watchdog, brownout, and interrupted-epoch resets.

## Cortex-M4/M33 evidence

Run `scripts/run-pqm4.sh` against a pinned pqm4 checkout. It executes functional
tests, deterministic host/board test-vector comparison, cycle and stack runs,
and code-size extraction for ML-KEM-512 and ML-DSA-44. Archive the pqm4 commit,
compiler version, board, clock, wait-state configuration, and raw CSV.

Energy is measured separately because pqm4 does not provide a calibrated power
rail. Use a Joulescope/Otii/PPK2 or a shunt plus synchronized GPIO trigger;
report idle-subtracted microjoules, voltage, sample rate, temperature, and at
least 100 keygen/encap/decap/sign/verify trials. Map results into
`ResourceMeasurement` and report median, p5, p95, and worst case.

`SecureDebugLifecycle` must be checked before secrets are provisioned.
`FaultMonitor` consumes clock/voltage/brownout and redundant-control alarms;
`RemoteAttestor` signs a boot/configuration/protocol-state digest; and
`TraceTrigger` synchronizes TVLA and energy acquisition. These are executable
port contracts, not evidence that a particular board implements them correctly.
