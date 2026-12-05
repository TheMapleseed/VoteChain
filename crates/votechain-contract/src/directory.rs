//! Public registration / participation directory.

use serde::{Deserialize, Serialize};
use votechain_core::{TokenId, Vid, VoteStatus};

/// Public directory row for a voter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// Public voter identifier.
    pub vid: Vid,
    /// Whether currently registered (not revoked).
    pub registered: bool,
    /// Whether they have cast.
    pub voted: bool,
    /// Linked token when present.
    pub token_id: Option<TokenId>,
}

/// Result of `public_check(vid)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicCheck {
    /// Registered on the live roll?
    pub registered: bool,
    /// Has voted?
    pub voted: bool,
}

impl PublicCheck {
    /// Derive public bits from a vote status, if any token exists.
    #[must_use]
    pub fn from_status(status: Option<VoteStatus>) -> Self {
        match status {
            None | Some(VoteStatus::Revoked) => Self {
                registered: false,
                voted: false,
            },
            Some(VoteStatus::Eligible) => Self {
                registered: true,
                voted: false,
            },
            Some(VoteStatus::Cast) => Self {
                registered: true,
                voted: true,
            },
        }
    }
}
