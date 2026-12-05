//! Core error types.

use thiserror::Error;

/// Errors originating from core type construction or validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// A string identifier was empty or whitespace-only.
    #[error("identifier must not be empty")]
    EmptyIdentifier,

    /// UUID parsing failed.
    #[error("invalid UUID: {0}")]
    InvalidUuid(String),

    /// Candidate id was not a UUIDv7.
    #[error("candidate id must be a UUIDv7")]
    NotUuidV7,
}
