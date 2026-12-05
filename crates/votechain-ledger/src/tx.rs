//! Ledger transactions mirroring the election contract API.

use serde::{Deserialize, Serialize};
use votechain_core::{
    BallotCiphertext, Candidate, CandidateId, ElectionPhase, Nullifier, TokenId, Vid,
};

/// A single state-transition transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tx {
    /// Advance election phase (AN only).
    SetPhase {
        /// Target phase.
        phase: ElectionPhase,
        /// Registrar attestation string.
        attestation: String,
    },
    /// Publish a candidate UUIDv7 row (AN only).
    AddCandidate {
        /// Candidate record.
        candidate: Candidate,
        /// Registrar attestation string.
        attestation: String,
    },
    /// Mint a soulbound Vote NFT (AN only).
    MintVoteNft {
        /// Public voter id.
        vid: Vid,
        /// Scoped nullifier.
        nullifier: Nullifier,
        /// Registrar attestation string.
        attestation: String,
    },
    /// Cast an encrypted ballot against an eligible token.
    CastVote {
        /// Token id.
        token_id: TokenId,
        /// Device-sealed ballot ciphertext.
        ballot: BallotCiphertext,
        /// Declared candidate (ZK-proven in production).
        candidate: CandidateId,
    },
    /// Revoke a token (AN only).
    Revoke {
        /// Token id.
        token_id: TokenId,
        /// Registrar attestation string.
        attestation: String,
    },
}
