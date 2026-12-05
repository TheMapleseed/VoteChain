//! Contract execution errors.

use thiserror::Error;
use votechain_core::CoreError;

/// Errors returned by election contract transitions.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractError {
    /// Underlying core validation failed.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Election is not in a phase that allows this action.
    #[error("action not allowed in the current election phase")]
    WrongPhase,

    /// Mint requires Authorized Node attestation.
    #[error("mint requires authorized registrar attestation")]
    UnauthorizedMint,

    /// Voter id already has a token.
    #[error("voter id already registered for this election")]
    DuplicateVid,

    /// Nullifier already used.
    #[error("nullifier already spent")]
    DuplicateNullifier,

    /// Token does not exist.
    #[error("vote token not found")]
    TokenNotFound,

    /// Token is not in ELIGIBLE status.
    #[error("vote token is not eligible to cast")]
    NotEligible,

    /// Candidate id is not in the contract table.
    #[error("unknown candidate id")]
    UnknownCandidate,

    /// Candidate id already published.
    #[error("candidate id already exists")]
    DuplicateCandidate,

    /// Token / vid mismatch.
    #[error("token does not belong to the given voter id")]
    VidMismatch,
}
