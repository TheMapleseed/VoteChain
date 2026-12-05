//! Scoped nullifier derivation.

use votechain_core::{ElectionId, Nullifier, StateId};

use crate::hash::digest32;

/// `Nullifier(C,E,S) = H(x_C || E || S || "vote")`.
#[must_use]
pub fn derive_nullifier(
    citizen_secret: &[u8],
    election: &ElectionId,
    state: &StateId,
) -> Nullifier {
    Nullifier::from_bytes(digest32(&[
        citizen_secret,
        election.as_str().as_bytes(),
        state.as_str().as_bytes(),
        b"vote",
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nullifier_is_deterministic() {
        let election = ElectionId::new("2026-general").expect("id");
        let state = StateId::new("TX").expect("id");
        let a = derive_nullifier(b"secret", &election, &state);
        let b = derive_nullifier(b"secret", &election, &state);
        assert_eq!(a, b);
        let c = derive_nullifier(b"other", &election, &state);
        assert_ne!(a, c);
    }
}
