#![forbid(unsafe_code)]

//! Classical comparison baseline for GarudaNet measurements.
//!
//! **This crate is not part of the GarudaNet protocol and offers no classical
//! fallback.** It exists so that the cost of the post-quantum design can be
//! measured against the classical constructions it replaces, in one process,
//! on one host, with the same symmetric layer, the same secret sharing and the
//! same wire conventions. It has three parts:
//!
//! * [`join`]: the four-message join of GarudaNet with X25519 in place of
//!   ML-KEM-512 and Ed25519 in place of ML-DSA. The message encoders, the
//!   transcript hash and the key derivation are GarudaNet's own.
//! * [`roots`]: pairwise mask roots from signed X25519 keys in place of
//!   signed ML-KEM keys and ciphertexts. The roots it yields drive
//!   GarudaNet's own aggregation rounds unchanged.
//! * [`secagg`]: the secure aggregation protocol of Bonawitz et al. (CCS 2017,
//!   Figure 4, the variant secure against an active adversary), which is the
//!   construction GarudaNet adapts. It agrees fresh Diffie-Hellman keys in
//!   every aggregation and recovers a dropout by reconstructing its private
//!   key.
//!
//! The crate is its own Cargo workspace. The classical primitives it links
//! never enter the dependency tree of the GarudaNet workspace.

pub mod join;
pub mod roots;
pub mod secagg;
pub mod suite;
