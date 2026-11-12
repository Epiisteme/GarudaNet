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
| `fuzz/` | Structure-aware cargo-fuzz targets wired to `backend/` |

## Implemented design surface

| Design area | Implementation |
| --- | --- |
| Ascon data plane (§4, §6) | Ascon-AEAD128 frames, header-bound associated data, structured nonces, direction-separated session keys, 64-frame replay windows for the current and previous epochs |
| PQ identity and join (§5, §7) | PA-signed device-certificate policy, revocation/role/epoch checks, ML-KEM-512 adapter, ML-DSA-44 (sensor) / ML-DSA-65 (PA/gateway) identity adapter, full transcript binding, mutual confirmation, labelled key derivation |
| Ephemeral KEM lifecycle | Single-use ML-KEM decapsulation key, zeroize-on-drop host adapter, verified erasure before M3, and an opaque-handle `ProtectedKemStore` embedded boundary |
| Fragmentation (§6.3) | 64-byte fragments, out-of-order reassembly, duplicate/conflict checks, object-level Ascon-Hash256 validation |
| MPC aggregation (§8) | Pairwise and self masking, 32-bit modular vectors, Shamir GF(2^8) sharing, signed survivor roster, fail-closed threshold, complete dropout-edge enforcement, range-check and clip utilities |
| Accumulator (§9) | Domain-separated Merkle tree, chained epoch digest, membership witnesses, adjacency-based non-membership witnesses |
| Aggregator/GW (§10) | Epoch state machine, signed attestation, gateway membership/threshold/dimension/replay policy, Tokio/Axum JSON control plane |
| Persistence (§10.2) | Hardware-authenticated hash-chain journal, disruption-safe A/B slots, monotonic epoch/version floors, boot recovery proofs, and verified reset key erasure |
| Embedded core | Independent allocation-free `no_std` crate with fixed-capacity frames, replay state, TRNG health tests, opaque protected-key handles, and Zephyr/RIOT adapter contracts |
| Revocation & rejoin | Epoch-scoped revocation list distribution, max CRL size, offline-sensor policy, make-before-break rekey wired to management message profile (ManagementPayload) |
| Threat model | Documented in `security/threat-model.md` — assets (A1–A12), adversaries (ADV-1–ADV-6), explicit non-goals (NG-1–NG-6), and claim→assumption mapping |
| Fuzz testing | Structure-aware fuzz targets: frame open, join decode, fragment reassembly, journal recover, gateway verify; property test for "AEAD fail ⇒ no replay commit" |
| Doctoral research profile | Attested private bounds, full-vector manifests, robust private-shard aggregation, fresh-secret group ratchet, unified crash recovery, authenticated adaptive policy, canonical CBOR/CoAP protected objects, TVLA analysis and an executable 5/16/32/64-node benchmark |

The default parameter profile is `n=32`, `t=22`, `d=4`, `R=2^32`, a
300-second epoch, and a 1024-epoch rekey interval. Configuration validation
enforces `16 <= n <= 64`, `2t > n`, `d <= 8`, quantisation overflow safety,
and the design's epoch/rekey bounds.

## Verification

```sh
cargo fmt --check
cargo test --workspace --all-features --offline
cargo clippy --workspace --all-targets --all-features --offline -- -D warnings
cargo run -p garudanet --release --offline --bin garudanet
cargo test -p garudanet-core --all-features --offline
cargo check -p garudanet-core --all-features --offline
npm --prefix frontend run build
scripts/run-research-benchmark.sh
```

The demo executes a real ML-KEM-512 round trip and ML-DSA-44 signed aggregate,
then verifies the accumulator chain at the gateway boundary. PA and gateway
identities now use ML-DSA-65 (NIST SL-3) while sensors remain at ML-DSA-44
(SL-2) to conserve energy and code size.

The join demo executes serialized M1-M4 messages with PA-signed ML-DSA-65
credentials, ephemeral ML-KEM, transcript signatures, Ascon key confirmation,
downgrade/revocation checks, and make-before-break rekeying. Standard revisions,
dependency versions, pending-errata policy, test-vector provenance, and
production-binding parameters are recorded in `security/crypto-provenance.toml`.

### Two-node WSN secure transaction

The focused example models two sensor nodes and a gateway. For this small
topology the gateway co-locates the aggregator and accumulator roles. Each node
executes the certificate-authenticated ML-KEM-512 join, encrypts its masked
reading in an Ascon-AEAD128 frame, and sends it to the gateway. The gateway
rejects tampering and replay, reconstructs the threshold masks, verifies the
ML-DSA-44 attestation and both Merkle witnesses, and releases only the aggregate.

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
| Executable Tamarin models (join, adversarial policy, rekey) | `security/model/` |
| Executable TLA+ lifecycle/recovery model | `security/tla/` |
| Malicious SecAgg security note | `security/secagg-security-note.md` |
| Research hypotheses and matrix | `RESEARCH_PROTOCOL.md` |
| Side-channel baseline | `security/side-channel-baseline.md` |
| External review checklist | `security/external-review-checklist.md` |
| Scalability analysis | `security/scalability-analysis.md` |
| Fuzz targets (5) | `fuzz/fuzz_targets/` |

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
