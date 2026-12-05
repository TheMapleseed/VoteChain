//! Cryptographic helpers for VoteChain.
//!
//! On-device ballot sealing here is a foundation primitive (XChaCha20-Poly1305)
//! under an election key. Production threshold ElGamal replaces this sealing
//! layer without changing contract call shapes.
//!
//! Copyright © The Mapleseed Inc. Author: David Harmon.

#![forbid(unsafe_code)]

mod ballot;
mod hash;
mod nullifier;

pub use ballot::{BallotSealError, ElectionSealKey, SealedBallot, seal_candidate, open_candidate};
pub use hash::{digest32, token_id_from_nullifier, tracker_from_cast};
pub use nullifier::derive_nullifier;
