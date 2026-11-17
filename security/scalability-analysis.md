# Scalability Analysis — Reducing Pairwise Blow-Up

## Measured cost of the implemented protocol

The implemented aggregation layer uses a complete pairwise graph, per-epoch
Shamir sharing of two secrets, hash commitments, a pairwise roster echo and
verified release. The first table gives lengths of objects produced by the
code. The second gives what those objects cost on the framed link. Both
come from `cargo run -p garudanet --release --example secagg_costs`. They
are host measurements of bytes, not radio measurements.

Bytes per sensor. Setup is once per mask-key generation; the rest is per
epoch. `t = floor(2n/3) + 1`; `c` is the collusion bound.

| n | t | c | setup sent | setup received | deal | shares received | echo | release | sent per epoch |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 4 | 2 | 6,795 | 19,602 | 863 | 632 | 80 | 220 | 1,163 |
| 8 | 6 | 3 | 8,193 | 34,541 | 1,403 | 1,100 | 140 | 325 | 1,868 |
| 16 | 11 | 5 | 11,589 | 75,377 | 2,843 | 2,348 | 300 | 605 | 3,748 |
| 32 | 22 | 11 | 18,153 | 161,401 | 5,723 | 4,844 | 620 | 1,165 | 7,508 |
| 64 | 43 | 21 | 31,167 | 350,857 | 11,483 | 9,836 | 1,260 | 2,285 | 15,028 |

Setup figures are means over the roster: the lowest-numbered sensor sends
`n - 1` ciphertexts and the highest receives `n - 1`. Received bytes count
every other sensor's signed key advertisement, one signed ciphertext
delivery per pair and the confirmations. More than half of what a sensor
receives is the advertisements, each carrying a 2,420-byte ML-DSA-44
signature. The figures exclude the peer certificates, 4,636 bytes each,
which a deployment must also distribute or provision.

Readings are 16 bytes per sensor per epoch at `d = 4`. At `n = 32` the
aggregation overhead is therefore about 470 times the payload. The deal
dominates: 36% of it is share commitments, 44% sealed shares and 17%
recovery hints. Sub-clusters of eight (Candidate 3 below) cut the per-epoch
cost to a quarter and are the practical route for IEEE 802.15.4 radios.

"Shares received" is the object a sensor receives in round 2: an 8-byte
participant bitmap and one 156-byte delivery from every other participant.

### On the framed link

Every object of an epoch travels in authenticated fragments
(`backend/src/transport.rs`, `garudanet_core::link`). A fragment carries up
to 64 bytes of object and costs 33 more on the air: 12 of frame header, 5 of
fragment header, 16 of tag. Per sensor per epoch, every sensor present, four
dimensions, an ML-DSA-65 roster signature:

| n | frames sent | object bytes sent | bytes sent on air | frames received | object bytes received | bytes received on air |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 21 | 1,212 | 1,905 | 66 | 4,059 | 6,237 |
| 8 | 32 | 1,917 | 2,973 | 75 | 4,587 | 7,062 |
| 16 | 61 | 3,797 | 5,810 | 96 | 5,995 | 9,163 |
| 32 | 120 | 7,557 | 11,517 | 140 | 8,811 | 13,431 |
| 64 | 237 | 15,077 | 22,898 | 228 | 14,443 | 21,967 |

Sent: share deal, masked input, echoes, release. Received: advertisement,
share deliveries, signed roster, relayed echoes. Framing adds 52% to what a
sensor sends at `n = 32`. The signed roster is 3,337 bytes whatever the
roster size, which is why small clusters receive far more than they send.
The figures are for a loss-free link. Each retransmitted fragment costs one
more frame of at most 97 bytes. `backend/tests/core_secagg.rs` asserts the
`n = 32` row against a run of 32 sensors.

### Memory on the sensor

Static memory of the aggregation rounds in the allocation-free core, from
`size_of` on a host. `embedded/README.md` explains the parts.

| n | driver with reassembly buffer | root table | reply buffer | two radio frames | total |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 5,232 | 528 | 2,843 | 272 | 8,875 |
| 32 | 8,280 | 1,040 | 5,723 | 272 | 15,315 |
| 64 | 16,344 | 2,064 | 11,483 | 272 | 30,163 |

## Problem
The current GarudaNet design uses a complete pairwise mask graph:
every pair of nodes in the cluster shares a unique seed. For `n=32`,
this is `n*(n-1)/2 = 496` seeds per cluster. For `n=64`, this grows
to 2016 seeds.

## Candidate Solutions

### Candidate 1: Seed Graph with Degree c ≪ n
Replace the complete graph with an expander graph of degree `c`
(e.g., `c = log2(n)`). Each node stores seeds for only `c` neighbors.
Recovery edges use the graph structure to route share reconstructions.

- **Pros**: Reduces seed storage from O(n^2) to O(n log n). Proven
  security: if the graph is a good expander, the masking still provides
  statistical security against coalitions of size `< t`.
- **Cons**: Requires graph construction logic; recovery may need
  multi-hop routing. Not all dropout patterns are recoverable.
- **Estimated pairwise reduction at n=32**: 496 → 160 (c=5)

### Candidate 2: PRF Masks from Topology + Epoch
Replace stored pairwise seeds with a PRF evaluated on (topology_hash,
epoch, node_id_i, node_id_j). Only the topology hash and epoch are
communicated; each node recomputes the mask on the fly.

- **Pros**: Zero pairwise storage; masks are deterministic from the
  topology and epoch. Churn only requires broadcasting the new
  topology hash.
- **Cons**: Compromise of the topology hash + one node's PRF key
  reveals all pairwise masks. PRF must be keyed per-sensor. A key held
  by one sensor cannot give two sensors a shared mask that the gateway
  does not know, so this candidate is not private against the gateway.
  It is listed for completeness and should not be adopted.
- **Estimated pairwise reduction at n=32**: 496 → 0 stored seeds
  (one PRF key per node)

### Candidate 3: Hierarchical Clusters
Group `n` nodes into sub-clusters of size `≤ 8`. Within a sub-cluster,
use complete pairwise masking (28 seeds for `≤ 8`). Sub-cluster
aggregates are combined via PQ-uplink to the backbone.

- **Pros**: Bounds pairwise state per node. Backbone nodes handle
  smaller sub-aggregates. Natural fit for physical cluster topology.
- **Cons**: Requires two-level aggregation; backbone node is a
  trust bottleneck. Latency increases.
- **Estimated pairwise reduction at n=32**: 496 → 4 × 28 = 112

## Recommendation (Analysis Required)
Before picking, benchmark:
1. Flash/RAM budget for seed storage on target MCU.
2. Expected churn rate (joins + leaves per rekey interval).
3. Physical topology (are nodes within range of all peers?).

**Default recommendation for v1**: Keep the complete graph, which is
what the privacy proof in `secagg-privacy.md` covers. If traffic or
storage pressure arises, adopt Candidate 3 (hierarchical clusters of at
most eight), which keeps the proof per sub-cluster. Candidate 1 changes
the connectivity argument of the proof and needs its own analysis.

## Recovery Scheduling
- Prioritize share multicasts: send missing shares before redundant
  data.
- Compress survivor bitmaps: use run-length encoding for sparse
  dropout patterns.
- Batch edge IDs: send `(survivor, [dropout1, dropout2, ...])` tuples
  instead of individual `(survivor, dropout)` pairs.
- Early-abort: if projected airtime for recovery exceeds remaining
  epoch fraction, fail the epoch immediately rather than wasting
  energy.

## Wire-Format Versioning for >64 Nodes
- Current: `survivor_bitmap` is `u64` (max 64 nodes).
- For >64 nodes: widen to `u128` or a byte vector with a count prefix.
- Drop `u64` bitmap assumption in accumulator/aggregator — use
  `BTreeSet<NodeId>` consistently.
- Plan multi-byte `NodeId` (currently `u16`) before external pilots
  lock v1 wire format.

## Gateway HA
- Dual gateway with shared chain head: both gateways observe the same
  accumulator chain; only one signs attestations per epoch.
- Failover: if primary GW fails to sign within epoch timeout, backup
  GW produces the attestation using the shared chain head.
- Attestation consumer API: external consumers verify GW signatures
  against the PA-issued GW certificate.

## Journal Lifecycle
- Authenticated checkpoints: periodically compact the journal by
  writing a signed checkpoint (epoch, accumulator chain, monotonic
  counters) and truncating prior entries.
- Rotation: when the journal exceeds a configurable maximum size
  (e.g., 64 KiB), atomically rotate to a new file.
- Remote attestation: expose the journal chain head for remote
  verification of the device's operational history.
