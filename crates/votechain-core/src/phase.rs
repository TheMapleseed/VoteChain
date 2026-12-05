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
