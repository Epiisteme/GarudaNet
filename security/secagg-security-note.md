# Input validation for aggregation: research note

The privacy of the aggregation layer is defined and proved in
`secagg-privacy.md`. This note covers the separate question of what the
gateway can check about a contribution before it enters the sum.

## Construction

Each node masks a bounded vector and signs an attestation binding node, epoch,
dimension count, bounds, reading commitment and masked-vector commitment
(`research::AttestedRangeProof`). A manifest binds every fragment to one
full-vector digest (`research::VectorManifest`). The gateway verifies those
bindings before accepting a contribution. Robust coordinate trimming is
performed only across already-private shard aggregates, never raw readings.

## What this does and does not give

The adversary controls the radio, can reorder, replay, corrupt or drop frames,
and may corrupt fewer sensors than `collusion_bound(n, t)`. The checks reject
an unattested or out-of-range vector, inconsistent fragments, and a
contribution from a revoked identity. They reduce to ML-DSA unforgeability,
collision resistance of the transcript hash, Ascon authenticity, and a
correct range check inside the sensor's isolation boundary.

`AttestedRangeProof` is hardware-attested validation, not a zero-knowledge
proof. It hides the reading on the wire but trusts the sensor isolation
boundary. A sensor whose boundary is broken can submit any masked value, and
the masks prevent the gateway from noticing. Robust aggregation tolerates
extreme shard aggregates; it cannot prove that a physical sensor measured the
real world honestly.

The aggregation layer is therefore private against the bound in
`secagg-privacy.md` and correct against forged shares and missing recovery
edges, but it is not secure against a malicious sensor that biases the sum.
Closing that gap needs a zero-knowledge range proof over the masked input,
which the artefact does not implement.
