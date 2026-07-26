# Scalability Analysis — Reducing Pairwise Blow-Up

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
  reveals all pairwise masks. PRF must be keyed per-sensor.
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

**Default recommendation for v1**: Keep the complete graph for
simplicity. If storage pressure arises, adopt Candidate 2
(PRF masks) as it requires no protocol changes to the aggregation
round structure — only the seed derivation changes.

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
