//! ECC errors.

use thiserror::Error;

/// Errors from erasure coding.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EccError {
    /// Invalid `n`/`k` parameters.
    #[error("invalid RS parameters: {0}")]
    InvalidParams(String),

    /// Encoding failed.
    #[error("encode failed: {0}")]
    Encode(String),

    /// Decoding failed (too many erasures/errors).
    #[error("decode failed: {0}")]
    Decode(String),

    /// Not enough shares to reconstruct.
    #[error("need at least {needed} shares, have {have}")]
    InsufficientShares { needed: usize, have: usize },
}
