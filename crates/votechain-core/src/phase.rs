//! Election phase state machine.

use serde::{Deserialize, Serialize};

/// Lifecycle phases of an election (proposal §Election Phases).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ElectionPhase {
    /// Parameters and contract deployment.
    #[default]
    Setup,
    /// Authorized Nodes mint Vote NFTs for verified registrants.
    Register,
    /// Casting is allowed.
    Open,
    /// No further casts.
    Closed,
    /// Tallies published.
    Tallied,
}

impl ElectionPhase {
    /// Linear rank used for forward-only transitions.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Setup => 0,
            Self::Register => 1,
            Self::Open => 2,
            Self::Closed => 3,
            Self::Tallied => 4,
        }
    }

    /// Whether `next` is strictly later in the election lifecycle.
    #[must_use]
    pub const fn can_advance_to(self, next: Self) -> bool {
        next.rank() > self.rank()
    }

    /// Whether minting is allowed in this phase.
    #[must_use]
    pub const fn allows_mint(self) -> bool {
        matches!(self, Self::Register)
    }

    /// Whether casting is allowed in this phase.
    #[must_use]
    pub const fn allows_cast(self) -> bool {
        matches!(self, Self::Open)
    }
}
