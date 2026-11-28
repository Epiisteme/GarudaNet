#![forbid(unsafe_code)]

//! GarudaNet host-side reference implementation of EPIC-PQ-WSN-2026-DD01.
//! The protocol core is platform-neutral; radio, durable storage and hardware
//! key isolation are injected at deployment boundaries.

pub mod accumulator;
pub mod aggregation;
#[cfg(feature = "pqc")]
pub mod api;
pub mod config;
pub mod crypto;
#[cfg(feature = "pqc")]
pub mod demo;
pub mod error;
pub mod fragment;
pub mod frame;
pub mod join;
#[cfg(feature = "pqc")]
pub mod mask_keys;
pub mod merkle;
pub mod persistence;
#[cfg(feature = "pqc")]
pub mod pqc;
#[cfg(feature = "pqc")]
pub mod pqc_join;
pub mod protocol;
#[cfg(feature = "pqc")]
pub mod research;
pub mod rounds;
pub mod shamir;
pub mod transport;

pub type NodeId = u16;
pub type Epoch = u32;
pub type Digest = [u8; 32];
pub type Seed = [u8; 32];
pub type Reading = Vec<u32>;
