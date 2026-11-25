# Ascon reference known-answer vectors

Byte-oriented known-answer vectors for the three SP 800-232 functions the
project uses. NIST's ACVP sample sets for Ascon are bit-oriented and half of
them use nonce masking, so the byte-oriented crates can express only a few of
their cases (see `../acvp/MANIFEST.md`). These files cover that gap.

They are copied unchanged from the test data that ships inside the crate
packages the project locks, where they reproduce the reference
implementation's known-answer files:

| File here | Source | Cases | SHA-256 |
| --- | --- | ---: | --- |
| `asconaead128.txt` | `ascon-aead` 0.6.0, `tests/data/ascon128.txt` | 1,089 | `6a5b08ddd81c0b4858d39a5572f2f81590b82f4a22fc72c6e67fe505248a6949` |
| `asconhash256.txt` | `ascon-hash` 0.4.0, `tests/data/asconhash.txt` | 1,025 | `b7d6fbc51362f0d62bc7e57b21f3e83242983434a7c92320a4956d915749df17` |
| `asconxof128.txt` | `ascon-hash` 0.4.0, `tests/data/asconxof.txt` | 1,025 | `c043088dd6efef78ef01ba2e00b3a5bc66d77b9258d981b84e71997a5d13d537` |

The crate packages are identified by the checksums in `Cargo.lock`. The
vectors are run by `backend/tests/ascon_reference_kat.rs` through the
project's own `crypto::seal`, `crypto::open`, `crypto::hash` and
`crypto::xof`, not through the crates directly. Their provenance is the
crate authors' packaging of the reference vectors, which is weaker than a
file fetched from NIST; they are not ACVP vectors.
