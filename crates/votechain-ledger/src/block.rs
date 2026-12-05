//! Block header and payload types.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use votechain_crypto::digest32;
use votechain_ecc::{share_commitment, BlockShare, ErasureCodec};

use crate::sign::{signature_message, AnKeypair, AnSignature, AnVerifier};
use crate::tx::Tx;
use crate::LedgerError;

/// Previous-hash for the genesis block.
pub const GENESIS_PREV: [u8; 32] = [0u8; 32];

/// Canonical block header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Block height starting at 0.
    pub height: u64,
    /// Hash of previous header (or [`GENESIS_PREV`]).
    pub prev_hash: [u8; 32],
    /// Digest over the transaction list.
    pub tx_root: [u8; 32],
    /// Digest over nullifiers touched in this block (payload-derived).
    pub nullifier_root: [u8; 32],
    /// Commitment to RS shares of the payload.
    pub ecc_commitment: [u8; 32],
    /// Unix epoch milliseconds.
    pub timestamp_unix_ms: u64,
    /// Authorized-node signatures meeting quorum.
    pub an_signatures: Vec<AnSignature>,
}

impl BlockHeader {
    /// Hash of this header (including signatures).
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let bytes = bincode::serialize(self).expect("BlockHeader serialization is infallible");
        digest32(&[b"votechain-block-hash-v1", &bytes])
    }

    /// Message that AN keys sign (excludes signature list).
    #[must_use]
    pub fn signing_digest(&self) -> [u8; 32] {
        signature_message(
            self.height,
            &self.prev_hash,
            &self.tx_root,
            &self.nullifier_root,
            &self.ecc_commitment,
            self.timestamp_unix_ms,
        )
    }
}

/// Block body: ordered transactions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BlockPayload {
    /// Transactions applied in order.
    pub txs: Vec<Tx>,
}

impl BlockPayload {
    /// Serialize for ECC encoding.
    ///
    /// # Errors
    /// Returns codec errors.
    pub fn encode(&self) -> Result<Vec<u8>, LedgerError> {
        Ok(bincode::serialize(self)?)
    }

    /// Decode from bytes.
    ///
    /// # Errors
    /// Returns codec errors.
    pub fn decode(bytes: &[u8]) -> Result<Self, LedgerError> {
        Ok(bincode::deserialize(bytes)?)
    }

    /// Merkle-style tx root (hash of concatenated tx digests).
    #[must_use]
    pub fn tx_root(&self) -> [u8; 32] {
        let mut parts = Vec::new();
        for tx in &self.txs {
            let bytes = bincode::serialize(tx).expect("Tx serialization is infallible");
            parts.push(digest32(&[&bytes]));
        }
        if parts.is_empty() {
            return digest32(&[b"empty-txs"]);
        }
        let refs: Vec<&[u8]> = parts.iter().map(AsRef::as_ref).collect();
        digest32(&refs)
    }

    /// Nullifier root over mint nullifiers in this payload.
    #[must_use]
    pub fn nullifier_root(&self) -> [u8; 32] {
        let mut digests = Vec::new();
        for tx in &self.txs {
            if let Tx::MintVoteNft { nullifier, .. } = tx {
                digests.push(*nullifier.as_bytes());
            }
        }
        digests.sort_unstable();
        if digests.is_empty() {
            return digest32(&[b"empty-nullifiers"]);
        }
        let refs: Vec<&[u8]> = digests.iter().map(AsRef::as_ref).collect();
        digest32(&refs)
    }
}

/// Full finalized block with ECC shares.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Header.
    pub header: BlockHeader,
    /// Payload.
    pub payload: BlockPayload,
    /// Reed–Solomon shares.
    pub shares: Vec<BlockShare>,
}

impl Block {
    /// Build, encode, and sign a block (single AN signer; quorum verified separately).
    ///
    /// # Errors
    /// Returns ECC or codec errors.
    pub fn propose(
        height: u64,
        prev_hash: [u8; 32],
        payload: BlockPayload,
        keypair: &AnKeypair,
        codec: &ErasureCodec,
    ) -> Result<Self, LedgerError> {
        let encoded = payload.encode()?;
        let shares = codec.encode(&encoded)?;
        let ecc_commitment = share_commitment(&shares);
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut header = BlockHeader {
            height,
            prev_hash,
            tx_root: payload.tx_root(),
            nullifier_root: payload.nullifier_root(),
            ecc_commitment,
            timestamp_unix_ms,
            an_signatures: Vec::new(),
        };
        let digest = header.signing_digest();
        header.an_signatures.push(keypair.sign(&digest));
        Ok(Self {
            header,
            payload,
            shares,
        })
    }

    /// Validate header links, AN quorum, ECC commitment, and reconstructable payload.
    ///
    /// # Errors
    /// Returns validation errors when the block is not canonical.
    pub fn validate(
        &self,
        expected_prev: &[u8; 32],
        expected_height: u64,
        verifier: &AnVerifier,
        codec: &ErasureCodec,
    ) -> Result<(), LedgerError> {
        if self.header.height != expected_height {
            return Err(LedgerError::Validation(format!(
                "height mismatch: got {}, expected {expected_height}",
                self.header.height
            )));
        }
        if &self.header.prev_hash != expected_prev {
            return Err(LedgerError::Validation("prev_hash mismatch".into()));
        }
        if self.header.tx_root != self.payload.tx_root() {
            return Err(LedgerError::Validation("tx_root mismatch".into()));
        }
        if self.header.nullifier_root != self.payload.nullifier_root() {
            return Err(LedgerError::Validation("nullifier_root mismatch".into()));
        }
        let commit = share_commitment(&self.shares);
        if commit != self.header.ecc_commitment {
            return Err(LedgerError::Validation("ecc_commitment mismatch".into()));
        }
        verifier.verify_quorum(&self.header.signing_digest(), &self.header.an_signatures)?;
        let recovered = codec.decode(&self.shares)?;
        let decoded = BlockPayload::decode(&recovered)?;
        if decoded != self.payload {
            return Err(LedgerError::Validation(
                "ECC-recovered payload mismatch".into(),
            ));
        }
        Ok(())
    }
}
