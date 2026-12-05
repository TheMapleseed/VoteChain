//! Reed–Solomon erasure coding for VoteChain block validity.
//!
//! Copyright © The Mapleseed Inc. Author: David Harmon.

#![forbid(unsafe_code)]

mod codec;
mod error;
mod params;

pub use codec::{BlockShare, ErasureCodec, reconstruct, share_commitment};
pub use error::EccError;
pub use params::RsParams;
