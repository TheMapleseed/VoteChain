//! Soulbound Vote NFT object.

use serde::{Deserialize, Serialize};

use crate::{
    ElectionId, Nullifier, StateId, TokenId, Tracker, Vid,
};

/// Lifecycle status of a Vote NFT.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VoteStatus {
    /// Registered; may cast once.
    Eligible,
    /// Ballot ciphertext attached; irreversible.
    Cast,
    /// Removed from the live register.
    Revoked,
}

impl VoteStatus {
    /// Whether this status counts as currently registered.
    #[must_use]
    pub const fn is_registered(self) -> bool {
        matches!(self, Self::Eligible | Self::Cast)
    }

    /// Whether this status means the person has voted.
    #[must_use]
    pub const fn has_voted(self) -> bool {
        matches!(self, Self::Cast)
    }
}

/// Encrypted ballot payload stored on a cast token (opaque to core).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BallotCiphertext {
    /// Sealed bytes produced on the voter device.
    pub bytes: Vec<u8>,
}

/// Soulbound vote token — exists only after Authorized Node mint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteNft {
    /// Globally unique token id.
    pub token_id: TokenId,
    /// Public voter identifier for directory lookups.
    pub vid: Vid,
    /// Election scope.
    pub election: ElectionId,
    /// State / jurisdiction scope.
    pub state: StateId,
    /// Current lifecycle status.
    pub status: VoteStatus,
    /// Empty until cast.
    pub ballot: Option<BallotCiphertext>,
    /// Scoped nullifier (one token / one cast).
    pub nullifier: Nullifier,
    /// Paper ↔ chain link after cast.
    pub tracker: Option<Tracker>,
}

impl VoteNft {
    /// Create a newly minted eligible token.
    #[must_use]
    pub fn mint(
        token_id: TokenId,
        vid: Vid,
        election: ElectionId,
        state: StateId,
        nullifier: Nullifier,
    ) -> Self {
        Self {
            token_id,
            vid,
            election,
            state,
            status: VoteStatus::Eligible,
            ballot: None,
            nullifier,
            tracker: None,
        }
    }
}
