//! Encode / decode block payloads into RS shares.

use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{EccError, RsParams};

fn digest32(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// One erasure-coded share of a block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockShare {
    /// Share index in `0..n`.
    pub index: usize,
    /// Share payload bytes.
    pub data: Vec<u8>,
}

/// Codec bound to fixed RS parameters.
#[derive(Debug)]
pub struct ErasureCodec {
    params: RsParams,
    rs: ReedSolomon,
}

impl ErasureCodec {
    /// Build a codec for the given parameters.
    ///
    /// # Errors
    /// Returns an error when the RS library rejects the parameters.
    pub fn new(params: RsParams) -> Result<Self, EccError> {
        let rs = ReedSolomon::new(params.k, params.parity())
            .map_err(|e| EccError::InvalidParams(e.to_string()))?;
        Ok(Self { params, rs })
    }

    /// Proposal default small-shard codec.
    ///
    /// # Errors
    /// Propagates parameter errors (should not fail for defaults).
    pub fn state_small() -> Result<Self, EccError> {
        Self::new(RsParams::state_small())
    }

    /// Access parameters.
    #[must_use]
    pub const fn params(&self) -> RsParams {
        self.params
    }

    /// Encode a payload into `n` shares.
    ///
    /// # Errors
    /// Returns encode errors from the RS library.
    pub fn encode(&self, payload: &[u8]) -> Result<Vec<BlockShare>, EccError> {
        let mut data_region = Vec::with_capacity(8 + payload.len());
        data_region.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        data_region.extend_from_slice(payload);

        let shard_len = pad_shard_len(data_region.len(), self.params.k);
        let mut data_shards: Vec<Vec<u8>> = Vec::with_capacity(self.params.k);
        for i in 0..self.params.k {
            let mut shard = vec![0u8; shard_len];
            let start = i * shard_len;
            if start < data_region.len() {
                let end = (start + shard_len).min(data_region.len());
                shard[..end - start].copy_from_slice(&data_region[start..end]);
            }
            data_shards.push(shard);
        }
        let mut parity: Vec<Vec<u8>> = (0..self.params.parity())
            .map(|_| vec![0u8; shard_len])
            .collect();

        self.rs
            .encode_sep(&data_shards, &mut parity)
            .map_err(|e| EccError::Encode(e.to_string()))?;

        let mut out = Vec::with_capacity(self.params.n);
        for (index, data) in data_shards.into_iter().enumerate() {
            out.push(BlockShare { index, data });
        }
        for (offset, data) in parity.into_iter().enumerate() {
            out.push(BlockShare {
                index: self.params.k + offset,
                data,
            });
        }
        Ok(out)
    }

    /// Reconstruct payload from any `k` valid shares (by index).
    ///
    /// # Errors
    /// Fails when fewer than `k` shares are supplied or decode fails.
    pub fn decode(&self, shares: &[BlockShare]) -> Result<Vec<u8>, EccError> {
        if shares.len() < self.params.k {
            return Err(EccError::InsufficientShares {
                needed: self.params.k,
                have: shares.len(),
            });
        }
        let shard_len = shares.first().map_or(0, |s| s.data.len());
        if shard_len == 0 {
            return Err(EccError::Decode("empty share".into()));
        }
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; self.params.n];
        for share in shares {
            if share.index >= self.params.n || share.data.len() != shard_len {
                return Err(EccError::Decode("share index or length mismatch".into()));
            }
            slots[share.index] = Some(share.data.clone());
        }
        Self::finish_decode(&self.rs, &self.params, slots)
    }

    /// Reconstruct from owned shares, moving shard bytes (no per-share clone).
    ///
    /// # Errors
    /// Fails when fewer than `k` shares are supplied or decode fails.
    pub fn decode_owned(&self, shares: Vec<BlockShare>) -> Result<Vec<u8>, EccError> {
        if shares.len() < self.params.k {
            return Err(EccError::InsufficientShares {
                needed: self.params.k,
                have: shares.len(),
            });
        }
        let shard_len = shares.first().map_or(0, |s| s.data.len());
        if shard_len == 0 {
            return Err(EccError::Decode("empty share".into()));
        }
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; self.params.n];
        for share in shares {
            if share.index >= self.params.n || share.data.len() != shard_len {
                return Err(EccError::Decode("share index or length mismatch".into()));
            }
            slots[share.index] = Some(share.data);
        }
        Self::finish_decode(&self.rs, &self.params, slots)
    }

    fn finish_decode(
        rs: &ReedSolomon,
        params: &RsParams,
        mut slots: Vec<Option<Vec<u8>>>,
    ) -> Result<Vec<u8>, EccError> {
        rs.reconstruct(&mut slots)
            .map_err(|e| EccError::Decode(e.to_string()))?;

        let mut data_region = Vec::new();
        for slot in slots.iter().take(params.k) {
            let shard = slot
                .as_ref()
                .ok_or_else(|| EccError::Decode("missing data shard after reconstruct".into()))?;
            data_region.extend_from_slice(shard);
        }
        if data_region.len() < 8 {
            return Err(EccError::Decode("truncated payload".into()));
        }
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&data_region[..8]);
        let len = usize::try_from(u64::from_le_bytes(len_bytes))
            .map_err(|_| EccError::Decode("length prefix too large".into()))?;
        let body = data_region
            .get(8..8 + len)
            .ok_or_else(|| EccError::Decode("length prefix out of range".into()))?;
        Ok(body.to_vec())
    }
}

fn pad_shard_len(total_len: usize, k: usize) -> usize {
    total_len.div_ceil(k).max(1)
}

/// Commitment over share digests (foundation binding for headers).
#[must_use]
pub fn share_commitment(shares: &[BlockShare]) -> [u8; 32] {
    let mut parts: Vec<[u8; 32]> = shares
        .iter()
        .map(|s| {
            let mut idx = [0u8; 8];
            idx.copy_from_slice(&(s.index as u64).to_le_bytes());
            digest32(&[&idx, &s.data])
        })
        .collect();
    parts.sort_unstable();
    let refs: Vec<&[u8]> = parts.iter().map(AsRef::as_ref).collect();
    digest32(&refs)
}

/// Reconstruct using the default small-shard parameters.
///
/// # Errors
/// Propagates codec errors.
pub fn reconstruct(shares: &[BlockShare]) -> Result<Vec<u8>, EccError> {
    ErasureCodec::state_small()?.decode(shares)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_drop_shares_and_recover() {
        let codec = ErasureCodec::state_small().expect("codec");
        let payload = b"votechain-block-payload-example".to_vec();
        let shares = codec.encode(&payload).expect("encode");
        assert_eq!(shares.len(), 16);

        // Drop 6 shares (n-k = 6 erasures tolerated).
        let kept: Vec<BlockShare> = shares.into_iter().filter(|s| s.index >= 6).collect();
        assert!(kept.len() >= 10);
        let recovered = codec.decode(&kept).expect("decode");
        assert_eq!(recovered, payload);
    }
}
