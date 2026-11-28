# GarudaNet

GarudaNet is a Rust + React monorepo implementing `EPIC-PQ-WSN-2026-DD01`: a
post-quantum protected wireless-sensor network with pairwise-masked secure
aggregation, an Axum/Tokio gateway, and an interactive operations console.

## Monorepo layout

| Path | Purpose |
| --- | --- |
| `backend/` | Rust protocol library, Axum API gateway, CLI, tests, and executable two-node example |
| `frontend/` | React 19 + Vite operations console; all runtime data comes from the API |
| `crates/garudanet-core/` | Allocation-free `no_std` embedded protocol boundary |
| `security/` | Threat model, provenance, hardware-root-of-trust and review evidence |
| `embedded/` | Zephyr/RIOT integration contracts and measurement guidance |
| `fuzz/` | Structure-aware cargo-fuzz targets wired to `backend/` and the embedded core |
| `baseline/` | Classical comparison baseline (X25519, Ed25519, the protocol of Bonawitz et al.) for measurement only; its own workspace, not part of the protocol |

## Implemented design surface

| Design area | Implementation |
| --- | --- |
| Ascon data plane (§4, §6) | Ascon-AEAD128 frames, header-bound associated data, structured nonces, direction-separated session keys, 64-frame replay windows for the current and previous epochs |
| PQ identity and join (§5, §7) | PA-signed device-certificate policy, revocation/role/epoch checks, ML-KEM-512 adapter, ML-DSA-44 (sensor) / ML-DSA-65 (PA/gateway) identity adapter, full transcript binding, mutual confirmation, labelled key derivation |
| Ephemeral KEM lifecycle | Single-use ML-KEM decapsulation key, zeroize-on-drop host adapter, verified erasure before M3, and an opaque-handle `ProtectedKemStore` embedded boundary |
| Fragmentation (§6.3) | 64-byte fragments, out-of-order reassembly, duplicate/conflict checks, object-level Ascon-Hash256 validation |
| Framed aggregation rounds (§6, §8) | Every object of an aggregation epoch, in both directions, travels in Ascon-AEAD128 link frames of at most 97 bytes: each 64-byte fragment is authenticated on its own and bound to sender, epoch, sequence, object kind, offset and length; replay precheck before the tag, commit after; retransmission under fresh sequence numbers; the gateway accepts a deal, echo set or release only from the sensor whose link key authenticated it; sensor and gateway commit each epoch to a counter that survives a restart before they seal a frame for it |
| Pairwise mask keys (§8) | Sensor-to-sensor ML-KEM-512 establishment of pairwise roots through the untrusted gateway: ML-DSA-signed generation keys, signed ciphertext digests, key confirmation, transcript-bound derivation, generation-key erasure |
| Hash-based certificates and committed keys | Optional, chosen by the provisioning authority and never negotiated. The authority certifies a batch of devices in one Merkle tree over Ascon-Hash256; a device holds the 33-byte anchor and a certificate carries a 322-byte inclusion proof (at 1,024 devices) where it carried a 3,309-byte ML-DSA-65 signature, which takes the join from 17,351 to 11,377 bytes. A sensor's certificate may commit to its ML-KEM keys for a run of generations, derived from a one-way chain of seeds; its advertisement then carries a 16-byte value drawn for the attempt and a 256-byte path (at 256 generations) where it carried a 2,420-byte ML-DSA-44 signature. A batch can be laid out by cluster, each cluster in one aligned subtree: a device derives its cluster's anchor from its own certificate, certificates then need 194 bytes of proof, or none when a sensor is given its cluster whole, and a device of another cluster is refused. Host and core implementations, several anchors per device and a signed anchor for later batches. See `security/merkle-certificates.md` for what this relies on and what it gives up |
| Secure aggregation (§8) | Double masking over 32-bit modular vectors with epoch-scoped secrets: fresh self-mask and recovery seeds every epoch, Shamir GF(2^8) sharing under pairwise AEAD keys, hash commitments to every share and secret, verified reconstruction, pairwise roster echo, single release per epoch, fail-closed threshold and complete dropout-edge enforcement, range-check and clip utilities |
| Accumulator (§9) | Domain-separated Merkle tree, chained epoch digest, membership witnesses, adjacency-based non-membership witnesses |
| Aggregator/GW (§10) | Epoch state machine, signed attestation, gateway membership/threshold/dimension/replay policy, Tokio/Axum JSON control plane |
| Persistence (§10.2) | Hardware-authenticated hash-chain journal, disruption-safe A/B slots, monotonic epoch/version floors, boot recovery proofs, and verified reset key erasure |
| Embedded core | Independent allocation-free `no_std` crate with fixed-capacity frames, replay state, TRNG health tests, opaque protected-key handles, Zephyr/RIOT adapter contracts, a complete sensor-side M1-M4 join (a 9,374-byte reassembly buffer, in-place parsers and a state machine that interoperates with the host gateway), the sensor side of mask-key establishment over a protected KEM store, and the sensor side of the aggregation rounds: the deal, mask, echo and release state machine over fixed arrays, the framed link, and a driver that turns downlink frames into uplink objects, byte-compatible with the host |
| Revocation & rejoin | Epoch-scoped revocation list distribution, max CRL size, offline-sensor policy, make-before-break rekey wired to management message profile (ManagementPayload) |
| Threat model | Documented in `security/threat-model.md` — assets (A1–A14), adversaries (ADV-1–ADV-6), explicit non-goals (NG-1–NG-6), and claim→assumption mapping |
| Fuzz testing | Ten cargo-fuzz targets: frame open, join decode, fragment reassembly, journal recover, gateway verify, secure-aggregation and mask-key decoders with round-trip checks, the embedded join parsers with a differential reassembly check against the host, the embedded aggregation rounds checked step by step against the host sensor, the framed link with the host and core receivers checked against each other, and the embedded mask-key establishment checked against the host sensor; property test for "AEAD fail ⇒ no replay commit" |
| Known-answer tests | NIST ACVP vectors for ML-KEM-512, ML-DSA-44, ML-DSA-65, Ascon-AEAD128, Ascon-Hash256 and Ascon-XOF128 run against the locked crate versions (`backend/tests/acvp_kat.rs`; vectors and their provenance under `backend/tests/vectors/acvp/`). This is a run of published vectors, not a validation certificate |
| Doctoral research profile | Attested private bounds, full-vector manifests, robust private-shard aggregation, fresh-secret group ratchet, unified crash recovery, authenticated adaptive policy, canonical CBOR/CoAP protected objects, TVLA analysis and an executable 5/16/32/64-node benchmark |

The default parameter profile is `n=32`, `t=22`, `d=4`, `R=2^32`, a
300-second epoch, and a 1024-epoch rekey interval. Configuration validation
enforces `16 <= n <= 64`, `2t > n`, `d <= 8`, quantisation overflow safety,
and the design's epoch/rekey bounds.

### What the aggregation layer guarantees

An aggregator that controls the network and colludes with `c` sensors learns
only the sum of the honest survivors' readings, in every epoch, whenever
`2t > n + c`. The default profile tolerates 11 colluding sensors; `t = 17`
tolerates one. The definition, the theorem and its proof are in
`security/secagg-privacy.md`. The counting argument at its core is model
checked in `security/tla/GarudaNetSecAgg.tla`, together with six mutants that
each remove one rule and must fail.

The layer detects forged shares and missing recovery edges. It does not stop
a malicious sensor from biasing the sum through its own input, and the proof
is written, not machine checked. At `n = 32` a sensor sends about 7.5 kB of
objects per epoch for dealing, masking, echoing and releasing, which is
11.5 kB on the air in 120 link frames, and it receives 13.4 kB in 140 frames.
`security/scalability-analysis.md` has the measured costs.

### Where the rounds run

The sensor side of the rounds exists twice. `backend/src/aggregation.rs` and
`backend/src/rounds.rs` are the host reference. `crates/garudanet-core` holds
the same state machine without allocation, with the link layer and a driver,
for a sensor node. `backend/tests/core_secagg.rs` runs the core against the
host gateway and host sensors over frames and compares the core's deal,
masked input, echoes and release with the host's byte for byte. At `n = 32`
the core needs 15.3 kB of static memory for the rounds. That figure comes
from `size_of` on a host. Nothing here has run on a microcontroller or over
a radio.

The core also runs the sensor side of mask-key establishment
(`crates/garudanet-core/src/mask_keys.rs`). It takes advertisements one at a
time, encapsulates to a peer as soon as that peer's key verifies, and keeps a
32-byte digest of each key, so no peer key is stored. The ML-KEM key, the
shared secrets and the roots stay behind a store trait.
`backend/tests/core_mask_keys.rs` establishes roots between core and host
sensors over ML-KEM-512 and ML-DSA-44 and then aggregates on them. With the
join and the rounds, the whole sensor side of the protocol now runs without
allocation. The sensor that encapsulates to all 31 peers needs a 26.3 kB
buffer for its bundle, which is the largest object a sensor ever builds.

A dealer that seals share pairs its holders cannot open still makes that
epoch fail, but its holders now report it with their masked input. The
aggregator names a dealer reported by more holders than may be faulty (the
collusion bound of the roster, and at least one), sets aside a holder that
reports more dealers than that, and leaves complaints below the bound
unresolved. An operator can quarantine a named dealer so that later epochs
run without it. The naming has a gap: a dealer that corrupts the pairs of
no more holders than the bound is reported and not named, and where
`3t >= 2n + 2`, which includes the default profile, that many corrupted
pairs are enough to make the epoch fail. The complaints then show a set of
sensors that contains a faulty one, not which. A complaint discloses no
secret. One liveness
limit remains: the gateway chooses epoch numbers, so it can exhaust a
sensor's epoch counter.

## Verification

```sh
cargo fmt --check
cargo test --workspace --all-features --offline
cargo clippy --workspace --all-targets --all-features --offline -- -D warnings
cargo run -p garudanet --release --offline --bin garudanet
cargo test -p garudanet-core --all-features --offline
cargo check -p garudanet-core --all-features --offline
cargo check -p garudanet-core --target thumbv7em-none-eabihf   # needs the target installed
cargo run -p garudanet --release --offline --example secagg_costs
npm --prefix frontend run build
scripts/run-research-benchmark.sh
scripts/run-secagg-model.sh     # TLC; needs scripts/fetch-tla-tools.sh once
scripts/run-fuzz.sh 300         # nightly toolchain and cargo-fuzz
```

`scripts/run-fuzz.sh` runs the targets one after another. Run them that way,
or a few at a time: two one-hour campaigns that ran all targets at once, twenty
sanitizer processes on twelve cores, stalled the host for minutes and lost
processes to libFuzzer's per-execution timeout. Neither found a crash or a
failed assertion, and neither counts as a completed campaign.

`backend/tests/core_join.rs` runs the embedded core's join state machine
against the host gateway, with every object fragmented and reassembled in the
core's fixed buffer, under the authority's signature and under a Merkle
anchor. `backend/tests/core_mask_keys.rs` does the same for
mask-key establishment, with signed and with committed generation keys, and `backend/tests/core_secagg.rs` for the
aggregation rounds: core sensors, alone and mixed with host sensors, run
whole epochs against the host gateway over the framed link, with dropouts,
a misbehaving gateway, lost and reordered fragments and a sensor reset.

The demo joins three sensors, establishes their pairwise mask roots over
ML-KEM-512, and runs three aggregation epochs: all present, one dropout, and
the dropout returned. Every aggregation object crosses the sensor links in
authenticated, fragmented frames, under the link keys of the joins. It then verifies the accumulator chain at the gateway
boundary. Every aggregation secret in the demonstration (pairwise roots, epoch
seeds, polynomial coefficients) and every join nonce comes from the
operating-system entropy source. PA and gateway
identities now use ML-DSA-65 (NIST SL-3) while sensors remain at ML-DSA-44
(SL-2) to conserve energy and code size.

The join demo executes serialized M1-M4 messages with PA-signed ML-DSA-65
credentials, ephemeral ML-KEM, transcript signatures, Ascon key confirmation,
downgrade/revocation checks, and make-before-break rekeying. Standard revisions,
dependency versions, pending-errata policy, test-vector provenance, and
production-binding parameters are recorded in `security/crypto-provenance.toml`.

### Classical baseline

`baseline/` measures GarudaNet against the classical constructions it
replaces, in one process: the join and pairwise key establishment with X25519
and Ed25519, and the secure aggregation protocol of Bonawitz et al. as
published. The same program measures GarudaNet's join and key establishment
in both of their forms, with signatures and with hash-based certificates and
committed keys. GarudaNet has no classical suite and no fallback; the crate is a
separate workspace so that no classical primitive enters the dependency tree
of `backend/` or `crates/garudanet-core`. See `baseline/README.md` for what
is compared, the choices made in the baseline's favour and what the
comparison leaves out.

```sh
cd baseline && cargo test && cargo run --release --bin garudanet-baseline > run.json
```

### Two-node WSN secure transaction

The focused example models two sensor nodes and a gateway. For this small
topology the gateway co-locates the aggregator and accumulator roles. Each node
executes the certificate-authenticated ML-KEM-512 join, establishes a pairwise
mask root with the other node, deals shares of its epoch secrets, encrypts its
masked reading in an Ascon-AEAD128 frame, and sends it to the gateway. The
deals, share deliveries, roster, echoes and releases travel in frames too. The
gateway rejects tampering and replay, verifies every released share against
its commitment, reconstructs the self-mask seeds, verifies the ML-DSA-65
attestation and both Merkle witnesses, and releases only the aggregate.

```sh
cargo run -p garudanet --release --offline --example two_node_gateway
```

Expected aggregate for node readings `[21, 55]` and `[24, 60]`:

```text
gateway released aggregate: [45, 115]
```

## Physical compromise, recovery, and updates

`backend/src/persistence.rs` authenticates every record with a hardware-held keyed hash
over the preceding tag, so deletion, reordering, and rewriting fail recovery.
Durable state alternates between authenticated A/B slots. Boot selects the
newest valid generation only when its epoch, firmware, and configuration are
consistent with hardware monotonic floors; it then erases volatile epoch keys
and emits a keyed recovery proof bound to the secure-boot measurement.

`SignedUpdateManifest` binds component, image digest, firmware/configuration
versions, and required boot measurement under the provisioning verifier. It
rejects unauthorized images and rollback before a bootloader performs staged,
disruption-safe installation. This is an RFC 9019/SUIT architecture boundary,
not a replacement for MCUboot, TF-M, or a vendor ROM secure-boot implementation.

The allocation-free core and RTOS/pqm4 measurement procedure are documented in
`embedded/README.md`. Run `scripts/run-pqm4.sh` with a pinned `PQM4_ROOT` and a
real Cortex-M4 board to collect functional, test-vector, cycle, stack, and
code-size evidence.

## Security documentation

| Document | Location |
| --- | --- |
| Threat model | `security/threat-model.md` |
| Crypto provenance & production binding | `security/crypto-provenance.toml` |
| Hardware RoT evidence pack | `security/hardware-rot-evidence.md` |
| Operational limits | `security/operational-limits.md` |
| Formal/symbolic analysis plan | `security/formal-analysis.md` |
| Executable Tamarin models (join, adversarial policy, rekey, join under a Merkle anchor) | `security/model/` |
| Hash-based certificates and committed generation keys | `security/merkle-certificates.md` |
| Executable TLA+ lifecycle/recovery model | `security/tla/` |
| Secure-aggregation privacy definition and proof | `security/secagg-privacy.md` |
| TLA+ model of the echo and release rules, with mutants | `security/tla/GarudaNetSecAgg.tla` |
| Input-validation note (attested ranges, manifests) | `security/secagg-security-note.md` |
| Research hypotheses and matrix | `RESEARCH_PROTOCOL.md` |
| Side-channel baseline | `security/side-channel-baseline.md` |
| External review checklist | `security/external-review-checklist.md` |
| Scalability analysis | `security/scalability-analysis.md` |
| Fuzz targets (10) | `fuzz/fuzz_targets/` |

## Full-stack development

Install the frontend once, then start each service in its own terminal:

```sh
npm install
scripts/start-backend.sh
scripts/start-frontend.sh
```

The Vite console is available at `http://127.0.0.1:5173` and proxies `/api`
to the Axum gateway at `http://127.0.0.1:8080`. Build the frontend with
`npm --prefix frontend run build`; Axum serves that production build from the
same origin when `GARUDANET_WEB_DIR=frontend/dist`.

Primary API endpoints:

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health/live`, `/health/ready` | Process liveness/readiness |
| GET | `/api/v1/overview` | Network summary and latest verified run |
| GET | `/api/v1/topology` | Nodes, protected links, roles, and credentials |
| GET | `/api/v1/security` | Evidence-labelled security control posture |
| GET | `/api/v1/config` | Normative profile and embedded limits |
| GET | `/api/v1/runs` | Bounded secure-transaction history |
| POST | `/api/v1/demo/run` | Execute the real PQC/Ascon two-node transaction |
| GET | `/api/v1/research/benchmark` | Read the latest in-process research evidence |
| POST | `/api/v1/research/benchmark` | Execute security cases and 5/16/32/64 scale matrix |

The standalone benchmark is the durable evidence path:

```sh
scripts/run-research-benchmark.sh
scripts/run-formal-analysis.sh
scripts/fetch-tla-tools.sh
scripts/fetch-apalache.sh
scripts/run-tla-analysis.sh
python3 scripts/tvla-analyze.py physical-traces.csv --output artifacts/tvla/report.json
```

The Tamarin suite contains three theories and 33 verified lemmas. It expands
the join into attacker-controlled serialized M1-M4 steps, exercises request
and response downgrade rejection, exact-message replay, time-ordered sensor
and gateway revocation, and a fresh-secret rekey after disclosure of both old
traffic keys. The proof logs are symbolic protocol evidence, not formal
refinement of the Rust implementation.

The TLA+ suite complements Tamarin with exhaustive finite-state TLC profiles
for three- and five-node epoch/roster transitions, A/B power-loss recovery,
monotonic rollback floors, make-before-break rekey, replay-window ordering,
and secure updates. A separate Apalache profile enables the combined model for
bounded symbolic safety checking. These results remain bounded model evidence,
not a refinement proof of the Rust, flash, secure-element, or boot-ROM code.

The host report deliberately leaves Cortex-M4/M33 cycles, flash, stack,
calibrated energy, RF delivery and physical TVLA fields unset. Populate those
only through the pinned pqm4 and board-instrumentation procedures.

## Deployment boundary

The repository now provides hardware-facing traits, RTOS adapter contracts, and
a reproducible pqm4 harness, but does not claim that host tests constitute real
secure-element, TrustZone, MCUboot, radio, or physical energy evidence. The
RustCrypto ML-KEM/ML-DSA crates are useful for
interoperable host validation but are not independently audited; embedded
deployments should bind the same protocol interfaces to audited pqm4/PQClean or
an HSM and execute the WP6 validation programme.
