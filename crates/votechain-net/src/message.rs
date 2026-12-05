//! Wire protocol messages.

use serde::{Deserialize, Serialize};
use votechain_ledger::Block;

/// Peer-to-peer messages.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NetMessage {
    /// Request current tip height.
    GetTip,
    /// Tip height response (`None` encoded as no chain).
    Tip {
        /// Tip height when present.
        height: Option<u64>,
    },
    /// Request a full block by height.
    GetBlock {
        /// Block height.
        height: u64,
    },
    /// Full block response.
    Block {
        /// Block body.
        block: Block,
    },
    /// Announce a newly finalized block.
    NewBlock {
        /// Block body.
        block: Block,
    },
    /// Error string from peer.
    Error {
        /// Human-readable error.
        message: String,
    },
}
