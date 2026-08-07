# External Design Review & Dependency Audit Checklist

## Purpose
This checklist is the living certification preparation tracker
(`provenance.toml` is the cert prep checklist). Complete all items
before any FIPS/CC certification path.

## Dependency Audit

- [ ] Pinned RustCrypto `ml-kem` version: 0.3.2 — review changelog for
      security fixes since fork.
- [ ] Pinned RustCrypto `ml-dsa` version: 0.1.1 — review changelog.
- [ ] Pinned `ascon-aead` version: 0.6 — verify constant-time claims.
- [ ] Pinned `ascon-hash` version: 0.4 — verify constant-time claims.
- [ ] `thiserror` — no runtime impact (proc macro only).
- [ ] `zeroize` — verify `Zeroize` impl covers all secret types.
- [ ] Audit `Cargo.lock` transitive dependencies for known CVEs.
- [ ] Run `cargo deny check advisories` / `cargo audit`.

## Cryptographic Verification

- [ ] ML-KEM-512: run NIST ACVP KAT vectors against host implementation.
- [ ] ML-KEM-512: run NIST ACVP KAT vectors against pqm4 binding.
- [ ] ML-DSA-44: run NIST ACVP KAT vectors against host implementation.
- [ ] ML-DSA-44: run NIST ACVP KAT vectors against pqm4 binding.
- [ ] ML-DSA-65: run NIST ACVP KAT vectors against host implementation.
- [ ] Ascon-AEAD128: run Ascon KAT vectors from CAESAR/ISO.
- [ ] Ascon-Hash256: run Ascon KAT vectors.

## Design Review

- [ ] Threat model (security/threat-model.md) reviewed by second party.
- [ ] Protocol handshake (join/rekey/confirm) reviewed by second party.
- [ ] Masking and aggregation arithmetic reviewed by second party.
- [ ] Accumulator (Merkle tree) soundness reviewed by second party.
- [ ] Persistence/journal/recovery state machine reviewed by second party.
- [ ] Embedded core (garudanet-core) traits reviewed by RTOS integrators.

## Implementation Review

- [ ] `backend/src/crypto.rs` — no variable-time operations on secrets.
- [ ] `backend/src/shamir.rs` — no variable-time GF(2^8) operations.
- [ ] `backend/src/frame.rs` — replay bitmap is constant-time.
- [ ] `backend/src/persistence.rs` — authenticated records are always verified.
- [ ] `backend/src/pqc.rs` — adapters are zeroizing correctly.
- [ ] `backend/src/join.rs` — transcript binding covers all fields.

## Certification Path

- [ ] FIPS 203 (ML-KEM): select CMVP lab.
- [ ] FIPS 204 (ML-DSA): select CMVP lab.
- [ ] Common Criteria: select target profile (e.g., PP-Module for
      post-quantum cryptography).
- [ ] Provable security: engage academic reviewer for UC/game-based
      SecAgg proof.

## Provenance Integrity

- [ ] `security/crypto-provenance.toml` — committed and signed.
- [ ] All ACVP test vectors archived with checksums.
- [ ] pqm4 commit pinned in `scripts/run-pqm4.sh`.
- [ ] Compiler version and flags committed with benchmark evidence.
