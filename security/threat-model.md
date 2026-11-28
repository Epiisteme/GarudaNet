# GarudaNet Threat Model

## Scope
This document defines the threat model for EPIC-PQ-WSN-2026-DD01 as
implemented by the GarudaNet reference stack. It enumerates assets,
adversaries, and non-goals, and maps each security claim in the README
to an explicit assumption.

Review date: 2026-11-16
Version: 1.1

---

## Assets

| ID  | Asset | Sensitivity | Lifetime |
| --- | --- | --- | --- |
| A1  | Per-node plaintext sensor reading (pre-mask) | Secret | One epoch window |
| A2  | Aggregate sum released by gateway | Internal | Released after attestation |
| A3  | Pairwise mask roots (sensor to sensor, ML-KEM derived) | Secret; never shared or revealed | One mask-key generation |
| A3a | Epoch pairwise mask seeds (derived from A3) | Secret; revealed for a dropout's edges only | One epoch |
| A4  | Self-mask seeds | Secret; reconstructed for survivors | One epoch |
| A4a | Recovery seeds | Secret; reconstructed for dropouts | One epoch |
| A5  | Long-term identity signing key (ML-DSA) | Secret | Certificate lifetime |
| A6  | Provisioning-authority signing key | Critical | Whole deployment lifetime |
| A7  | Session uplink/downlink keys (Ascon) | Secret | One rekey interval |
| A8  | Journal / state-slot authentication key | Critical | Device lifetime |
| A9  | Epoch accumulator chain | Integrity-protected | Append-only |
| A10 | Device certificates | Public | Certificate validity period |
| A11 | Configuration (cluster topology, thresholds) | Integrity-protected | Per-deployment |
| A12 | Firmware image | Integrity-protected | Per-update |
| A13 | Merkle anchor of a certificate batch (where certificates are hash-based) | Integrity-protected; public | Until the batch is retired |
| A14 | Seed of a sensor's committed generation keys (where keys are committed) | Secret; its current value yields every later key of the window and no earlier one | The committed window |

## Adversaries

| ID  | Adversary | Resources | Goal |
| --- | --- | --- | --- |
| ADV-1 | Radio-level eavesdropper | Passive sniffing of all PHY frames within range | Recover individual readings or long-term secrets |
| ADV-2 | Compromised sensor node | Full control of up to `c` sensor nodes with `2t > n + c`; can deviate from protocol and collude with ADV-3 | Disrupt aggregation, leak peer readings, forge attestations |
| ADV-3 | Compromised aggregator/gateway | Full control of AGN or GW node and of all relayed traffic; may show different rosters to different sensors | Release false aggregate, suppress inputs, recover individual readings |
| ADV-4 | Physical attacker | Physical access to a device; side-channel, fault injection, invasive probing | Extract long-term secrets, bypass secure boot, rollback state |
| ADV-5 | Quantum archive adversary | Stores all ciphertexts today; cryptanalytically relevant quantum computer in future | Break PKE/KEM and signature schemes retroactively |
| ADV-6 | Network-level DoS | Jamming, flooding, selective dropping of frames | Prevent epoch completion, force epoch failure, waste energy |

## Non-Goals

| NG-ID | Non-goal | Rationale |
| --- | --- | --- |
| NG-1 | Malicious reading integrity: the protocol does not guarantee that a sensor reports ground truth. Range checks and commit-and-prove are mitigations but cannot prevent a sensor from reporting a fabricated reading consistent with the protocol. A compromised sensor can also bias the sum through its masked input or through wrong recovery hints. | Physical sensing is outside the protocol boundary; bounding masked inputs needs a zero-knowledge range proof. |
| NG-2 | Availability under persistent radio jamming. | Jamming is a PHY-layer problem; protocol can detect and report but not prevent. |
| NG-3 | Retrospective secrecy of an already-compromised epoch key. | The fresh-secret ratchet protects future epochs after recovery but cannot make plaintext exposed during compromise secret again. |
| NG-4 | Anonymity / unlinkability of sensor identities. | Device certificates are presented in the clear during join. |
| NG-5 | Resistance to traffic analysis. | Frame sizes, timing, and radio signatures leak topology and epoch state. |
| NG-6 | Formal verification of the full Rust implementation (as opposed to the symbolic protocol model). | The executable Tamarin model abstracts implementation, arithmetic and hardware semantics; refinement verification remains future work. |
| NG-7 | Aggregate correctness against a malicious aggregator, and aggregation liveness. | The aggregator can release a wrong sum or stop an epoch. The attestation binds it to what it released. Epochs fail closed. |
| NG-8 | Forward secrecy of pairwise mask roots within a mask-key generation, and security under adaptive corruption. | A sensor compromised mid-generation exposes its own roots. The privacy proof assumes static corruption. |

## Claim-to-Assumption Mapping

Every security claim in the README table depends on at least one of the
following assumptions:

| Claim (from README) | Assumptions |
| --- | --- |
| Ascon-AEAD128 frames, header-bound associated data, structured nonces, direction-separated session keys, 64-frame replay windows | ADV-1 cannot break Ascon-AEAD128; ADV-4 cannot extract Ascon keys before erasure; nonce uniqueness per (cluster, src, direction, epoch, sequence) |
| PA-signed device-certificate policy, revocation/role/epoch checks, ML-KEM-512 adapter, ML-DSA-44 identity adapter, full transcript binding, mutual confirmation, labelled key derivation | ADV-3 on PA is out of scope (PA is trusted); ADV-5 cannot break ML-KEM-512 or ML-DSA-44 before the epoch window closes; ADV-4 cannot extract PA signing key |
| 64-byte fragments, out-of-order reassembly, duplicate/conflict checks, object-level Ascon-Hash256 validation | ADV-2 cannot produce a valid Ascon-Hash256 digest for a forged object without the correct preimage |
| Aggregation objects in authenticated fragments; gateway accepts an object only from the sensor whose link key authenticated it | ADV-1 and ADV-2 cannot break Ascon-AEAD128; link keys come from an authenticated join; a sender never reuses a sequence number within an epoch, and sensor and gateway each commit an epoch to a counter that survives a restart before sealing a frame for it; the gateway holds every link key, so the link authenticates sensors to the gateway and the gateway to sensors but hides nothing from the gateway |
| Sensor-to-sensor ML-KEM-512 establishment of pairwise mask roots | ML-KEM-512 is IND-CCA2; ML-DSA is EUF-CMA; the PA is trusted; ADV-3 relays but cannot substitute a signed key or ciphertext |
| Double masking with epoch-scoped secrets, Shamir GF(2^8) sharing, verified reconstruction, roster echo, single release, fail-closed threshold, complete dropout-edge enforcement | ADV-3 colluding with `c` sensors learns only the sum of the honest survivors' readings when `2t > n + c` and at least two sensors are honest; assumptions A1 to A6 of `secagg-privacy.md`; static corruption; sensors keep their highest dealt epoch in monotonic storage |
| Domain-separated Merkle tree, chained epoch digest, membership witnesses, adjacency-based non-membership witnesses | ADV-3 cannot produce a valid witness for a non-contributing node; hash function is collision-resistant |
| Epoch state machine, signed attestation, gateway membership/threshold/dimension/replay policy | ADV-3 cannot forge ML-DSA-44 attestation signature; ADV-1 cannot replay across epochs |
| Hardware-authenticated hash-chain journal, disruption-safe A/B slots, monotonic epoch/version floors, boot recovery proofs, and verified reset key erasure | ADV-4 cannot bypass secure-element authentication; monotonic counters survive power loss; key erasure is physical |

## Adversary-to-Asset Mapping

| Adversary | Primary assets at risk | Mitigation |
| --- | --- | --- |
| ADV-1 (eavesdropper) | A1, A3, A4, A7 | AEAD encryption on all frames; KEM protects key establishment; masks prevent reading recovery from ciphertext alone |
| ADV-2 (compromised sensor) | A1 (peer readings via masks), A8, A9 | Pairwise roots are per pair, so a compromised sensor exposes only its own edges; up to `c` colluding sensors with `2t > n + c` learn only the honest sum; forged shares are rejected and attributed; a dealer that seals unusable share pairs is reported by its holders and named when more of them report it than may be faulty (`max(1, 2t - n - 1)`), which leaves a dealer that corrupts fewer pairs unnamed even where that fails the epoch; fail-closed on insufficient survivors |
| ADV-3 (compromised AGN/GW) | A1, A2, A9 | Pairwise roots are established end to end, so the gateway holds no mask key; sensors echo the roster to each other and release once per epoch, so an equivocating gateway cannot unmask an input; recovered material is scoped to one epoch; signed attestation is verifiable by any party with the PA public key; accumulator chain prevents retroactive modification |
| ADV-4 (physical) | A5, A6, A7, A8, A11, A12 | Secure boot, monotonic counters, verified key erasure, authenticated journal, A/B slots |
| ADV-5 (quantum archive) | A3, A5, A6, A7 | ML-KEM-512 / ML-DSA-44 provide post-quantum security at NIST SL-1/SL-2; ML-DSA-65 for PA/gateway at SL-3; pairwise mask roots rest on ML-KEM-512 as the link keys do |
| ADV-6 (DoS) | A2 (availability) | Threshold with dropouts allows progress if >= t nodes survive; epoch timeout forces failure rather than indefinite wait |
