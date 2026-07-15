#![forbid(unsafe_code)]

//! GarudaNet host-side reference implementation of EPIC-PQ-WSN-2026-DD01.
//! The protocol core is platform-neutral; radio, durable storage and hardware
//! key isolation are injected at deployment boundaries.

pub mod accumulator;
pub mod aggregation;
pub mod config;
pub mod crypto;
pub mod error;
pub mod fragment;
pub mod frame;
pub mod persistence;
#[cfg(feature = "pqc")]
pub mod pqc;
pub mod protocol;
pub mod shamir;

pub type NodeId = u16;
pub type Epoch = u32;
pub type Digest = [u8; 32];
pub type Seed = [u8; 32];
pub type Reading = Vec<u32>;
