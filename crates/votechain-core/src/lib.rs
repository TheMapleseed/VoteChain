//! Core VoteChain domain types.
//!
//! Copyright © The Mapleseed Inc. Author: David Harmon.

#![forbid(unsafe_code)]

mod candidate;
mod error;
mod ids;
mod phase;
mod vote_nft;

pub use candidate::{Candidate, CandidateId, ContestId};
pub use error::CoreError;
pub use ids::{ElectionId, Nullifier, StateId, TokenId, Tracker, Vid};
pub use phase::ElectionPhase;
pub use vote_nft::{BallotCiphertext, VoteNft, VoteStatus};
