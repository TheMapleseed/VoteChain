//! Tunnel errors.

use thiserror::Error;

/// Errors from handshake or sealed-record I/O.
#[derive(Debug, Error)]
pub enum TunnelError {
    /// Underlying TCP / I/O failure.
    #[error("tunnel I/O: {0}")]
    Io(#[from] std::io::Error),
    /// Peer sent an unexpected handshake shape or magic.
    #[error("tunnel handshake: {0}")]
    Handshake(String),
    /// AEAD open failed (tamper, wrong key, or nonce reuse).
    #[error("tunnel decrypt failed")]
    Decrypt,
    /// AEAD seal failed.
    #[error("tunnel encrypt failed")]
    Encrypt,
    /// Record larger than the configured maximum.
    #[error("tunnel record too large")]
    RecordTooLarge,
    /// Key derivation failure.
    #[error("tunnel key derivation failed")]
    KeyDerivation,
    /// ML-KEM operation failed.
    #[error("ML-KEM: {0}")]
    MlKem(&'static str),
}
