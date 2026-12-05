//! Post-quantum hybrid encrypted tunnel for VoteChain.
//!
//! Layering (bottom → top):
//! 1. TCP byte stream
//! 2. **This crate** — ML-KEM-768 + X25519 handshake, then XChaCha20-Poly1305 records
//! 3. `votechain-net` — application `NetMessage` frames
//!
//! Copyright © The Mapleseed Inc. Author: David Harmon.

#![forbid(unsafe_code)]

mod error;
mod handshake;
mod session;

pub use error::TunnelError;
pub use handshake::{accept_tunnel, connect_tunnel, TunnelRole};
pub use session::PqTunnel;
