//! VoteChain peer networking (length-prefixed TCP frames).
//!
//! Copyright © The Mapleseed Inc. Author: David Harmon.

#![forbid(unsafe_code)]

mod frame;
mod message;
mod peer;

pub use frame::{read_frame, write_frame};
pub use message::NetMessage;
pub use peer::{
    apply_fetched_blocks, dial_and_exchange, fetch_blocks_from_peer, serve_peer, sync_from_peer,
};
