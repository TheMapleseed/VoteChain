//! Digests used for token ids and trackers.

use sha2::{Digest, Sha256};
use votechain_core::{Nullifier, TokenId, Tracker};

/// SHA-256 digest truncated/returned as 32 bytes.
#[must_use]
pub fn digest32(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// `token_id = H(N || E || S)` as in the proposal.
#[must_use]
pub fn token_id_from_nullifier(
    nullifier: &Nullifier,
    election: &str,
    state: &str,
) -> TokenId {
    TokenId::from_bytes(digest32(&[
        nullifier.as_bytes(),
        election.as_bytes(),
        state.as_bytes(),
    ]))
}

/// Tracker binding a cast ciphertext to a token for paper receipts.
#[must_use]
pub fn tracker_from_cast(ballot_bytes: &[u8], receipt_domain: &[u8], token_id: &TokenId) -> Tracker {
    Tracker::from_bytes(digest32(&[
        ballot_bytes,
        receipt_domain,
        token_id.as_bytes(),
    ]))
}
