//! Dracoda: post-quantum split-key encryption (formats in FORMAT.md). No outside cryptographic review yet.
//!
//! The library: the constant-time GF(2^8) field, Shamir split and interpolation, the one
//! module that reads the operating system's randomness, the X-Wing seal key wrapper, the share, keyset and
//! sealed-file formats, the command line and its terminal look. Rotate and reshare build on it.
#![forbid(unsafe_code)]

pub mod cli;
pub mod combine;
pub mod fsio;
pub mod gf256;
pub mod kem;
pub mod keyset;
pub mod log;
pub mod prim;
pub mod rng;
pub mod rotate;
pub mod seal;
pub mod selftest;
pub mod shamir;
pub mod share;
pub mod stdio;
pub mod ui;
pub mod words;
