//! Reed–Solomon parameter sets aligned with the proposal.

use crate::EccError;

/// `RS[n, k]` parameters (`n` total shares, `k` data shares).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsParams {
    /// Total shares (data + parity).
    pub n: usize,
    /// Data shares required to reconstruct.
    pub k: usize,
}

impl RsParams {
    /// State shard (small) defaults from the proposal: `RS[16, 10]`.
    #[must_use]
    pub const fn state_small() -> Self {
        Self { n: 16, k: 10 }
    }

    /// Validate and construct.
    ///
    /// # Errors
    /// Returns an error when `k == 0` or `n <= k`.
    pub fn new(n: usize, k: usize) -> Result<Self, EccError> {
        if k == 0 || n <= k {
            return Err(EccError::InvalidParams(format!(
                "require 0 < k < n, got n={n}, k={k}"
            )));
        }
        Ok(Self { n, k })
    }

    /// Number of parity shares.
    #[must_use]
    pub const fn parity(self) -> usize {
        self.n - self.k
    }
}
