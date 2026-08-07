# Malicious-secure aggregation research note

## Construction

Each node masks a bounded vector, signs an attestation binding node, epoch,
dimension count, bounds, reading commitment and masked-vector commitment. A
manifest binds every fragment to one full-vector digest. The gateway verifies
those bindings before accepting a contribution. Robust coordinate trimming is
performed only across already-private shard aggregates, never raw readings.

## Security game and assumptions

The adversary controls the radio, can reorder, replay, corrupt or drop frames,
and may corrupt fewer nodes than the configured threshold. It wins integrity if
the released result includes an unattested/out-of-range vector, inconsistent
fragments, or a contribution from a revoked identity. It wins privacy if it
learns an honest individual reading beyond the declared leakage account.

The implementation reduces integrity to ML-DSA unforgeability, collision
resistance of the transcript hash, Ascon authenticity, correct secure-element
range checking, and threshold honesty. Privacy additionally assumes pairwise
mask secrecy, erasure of recovered masks, no forbidden collusion between the
gateway and enough nodes, and that metadata in `LeakageAccount` is acceptable.

## Explicit limitations

`AttestedRangeProof` is hardware-attested validation, not a zero-knowledge
proof. It hides the reading on the wire but trusts the sensor isolation
boundary. Robust aggregation tolerates extreme shard aggregates; it cannot
prove that a malicious physical sensor measured the real world honestly. This
note is a falsifiable construction argument, not a peer-reviewed UC proof.
