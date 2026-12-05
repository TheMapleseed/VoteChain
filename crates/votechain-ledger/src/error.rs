//! Ledger errors.

use thiserror::Error;
use votechain_contract::ContractError;
use votechain_ecc::EccError;

/// Errors from ledger construction, validation, or storage.
#[derive(Debug, Error)]
pub enum LedgerError {
    /// Contract transition failed.
    #[error(transparent)]
    Contract(#[from] ContractError),

    /// ECC encode/decode failed.
    #[error(transparent)]
    Ecc(#[from] EccError),

    /// Serialization failed.
    #[error("codec: {0}")]
    Codec(String),

    /// Chain link or signature invalid.
    #[error("validation: {0}")]
    Validation(String),

    /// Persistence error.
    #[error("store: {0}")]
    Store(String),

    /// Missing block or tip.
    #[error("not found: {0}")]
    NotFound(String),

    /// Unauthorized propose (public node).
    #[error("authorized role required")]
    Unauthorized,
}

impl From<bincode::Error> for LedgerError {
    fn from(value: bincode::Error) -> Self {
        Self::Codec(value.to_string())
    }
}

impl From<redb::Error> for LedgerError {
    fn from(value: redb::Error) -> Self {
        Self::Store(value.to_string())
    }
}

impl From<redb::DatabaseError> for LedgerError {
    fn from(value: redb::DatabaseError) -> Self {
        Self::Store(value.to_string())
    }
}

impl From<redb::TransactionError> for LedgerError {
    fn from(value: redb::TransactionError) -> Self {
        Self::Store(value.to_string())
    }
}

impl From<redb::StorageError> for LedgerError {
    fn from(value: redb::StorageError) -> Self {
        Self::Store(value.to_string())
    }
}

impl From<redb::TableError> for LedgerError {
    fn from(value: redb::TableError) -> Self {
        Self::Store(value.to_string())
    }
}

impl From<redb::CommitError> for LedgerError {
    fn from(value: redb::CommitError) -> Self {
        Self::Store(value.to_string())
    }
}
