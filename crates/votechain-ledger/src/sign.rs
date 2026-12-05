//! Authorized-node block signatures (ed25519).

use std::collections::HashSet;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;
use votechain_crypto::digest32;

use crate::LedgerError;

/// AN signing keypair.
pub struct AnKeypair {
    /// Node identifier (matches KDL `node_id`).
    pub node_id: String,
    signing: SigningKey,
}

impl AnKeypair {
    /// Generate a fresh keypair for `node_id`.
    #[must_use]
    pub fn generate(node_id: impl Into<String>) -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self {
            node_id: node_id.into(),
            signing,
        }
    }

    /// Reconstruct from 32-byte secret seed.
    #[must_use]
    pub fn from_bytes(node_id: impl Into<String>, secret: [u8; 32]) -> Self {
        Self {
            node_id: node_id.into(),
            signing: SigningKey::from_bytes(&secret),
        }
    }

    /// Verifying (public) key bytes.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Hex-encoded verifying key (for config / peer trust).
    #[must_use]
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key_bytes())
    }

    /// Sign a header digest.
    #[must_use]
    pub fn sign(&self, message: &[u8; 32]) -> AnSignature {
        let sig = self.signing.sign(message);
        AnSignature {
            node_id: self.node_id.clone(),
            public_key: self.verifying_key_bytes(),
            signature: sig.to_bytes(),
        }
    }

    /// Export the 32-byte signing seed for encrypted-at-rest persistence.
    #[must_use]
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }
}

/// One AN signature on a block header digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnSignature {
    /// Signer node id.
    pub node_id: String,
    /// ed25519 public key bytes.
    pub public_key: [u8; 32],
    /// ed25519 signature bytes.
    #[serde(with = "BigArray")]
    pub signature: [u8; 64],
}

/// Trusted AN public keys used to verify quorum.
#[derive(Clone, Debug, Default)]
pub struct AnVerifier {
    /// node_id → public key
    keys: Vec<(String, [u8; 32])>,
    /// Required distinct valid signatures.
    quorum: usize,
}

impl AnVerifier {
    /// Build a verifier with quorum threshold.
    #[must_use]
    pub fn new(quorum: usize, keys: Vec<(String, [u8; 32])>) -> Self {
        Self {
            keys,
            quorum: quorum.max(1),
        }
    }

    /// Verify that `sigs` meet quorum over `message`.
    ///
    /// # Errors
    /// Returns validation error when quorum is not met.
    pub fn verify_quorum(
        &self,
        message: &[u8; 32],
        sigs: &[AnSignature],
    ) -> Result<(), LedgerError> {
        let mut accepted = 0usize;
        let mut seen = HashSet::new();
        for sig in sigs {
            if !seen.insert(sig.node_id.as_str()) {
                continue;
            }
            let trusted = self
                .keys
                .iter()
                .find(|(id, pk)| id == &sig.node_id && *pk == sig.public_key);
            let Some((_, pk)) = trusted else {
                continue;
            };
            let vk = VerifyingKey::from_bytes(pk).map_err(|e| {
                LedgerError::Validation(format!("bad public key for {}: {e}", sig.node_id))
            })?;
            let signature = Signature::from_bytes(&sig.signature);
            if vk.verify(message, &signature).is_ok() {
                accepted += 1;
            }
        }
        if accepted < self.quorum {
            return Err(LedgerError::Validation(format!(
                "AN quorum not met: have {accepted}, need {}",
                self.quorum
            )));
        }
        Ok(())
    }
}

/// Domain-separated digest of unsigned header fields.
#[must_use]
pub fn signature_message(
    height: u64,
    prev_hash: &[u8; 32],
    tx_root: &[u8; 32],
    nullifier_root: &[u8; 32],
    ecc_commitment: &[u8; 32],
    timestamp_unix_ms: u64,
) -> [u8; 32] {
    let h = height.to_le_bytes();
    let t = timestamp_unix_ms.to_le_bytes();
    digest32(&[
        b"votechain-header-v1",
        &h,
        prev_hash,
        tx_root,
        nullifier_root,
        ecc_commitment,
        &t,
    ])
}
