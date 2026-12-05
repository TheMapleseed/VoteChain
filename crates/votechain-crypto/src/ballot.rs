//! On-device end-to-end ballot sealing.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use thiserror::Error;
use votechain_core::{BallotCiphertext, CandidateId};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors from sealing or opening a ballot on device.
#[derive(Debug, Error)]
pub enum BallotSealError {
    /// AEAD encryption failed.
    #[error("encryption failed")]
    Encrypt,
    /// AEAD decryption failed (tamper or wrong key).
    #[error("decryption failed")]
    Decrypt,
    /// Plaintext was not a valid candidate UUID.
    #[error("sealed payload was not a valid candidate id")]
    InvalidPayload,
}

/// Election sealing key held for device E2E (prototype stand-in for threshold `pk_T`).
///
/// Production builds must replace this with threshold ElGamal under HSM custody.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ElectionSealKey {
    key: [u8; 32],
}

impl ElectionSealKey {
    /// Generate a fresh random sealing key (dev / prototype only).
    #[must_use]
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }

    /// Load from raw bytes.
    #[must_use]
    pub const fn from_bytes(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Borrow the raw key bytes (dev / prototype persistence only).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }
}

/// Sealed ballot ready for chain submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBallot {
    /// Ciphertext stored on the Vote NFT.
    pub ciphertext: BallotCiphertext,
    /// Nonce used for this seal (public).
    pub nonce: [u8; 24],
}

/// Encrypt a candidate UUIDv7 on the voter device.
///
/// # Errors
/// Returns [`BallotSealError::Encrypt`] if AEAD fails.
pub fn seal_candidate(
    key: &ElectionSealKey,
    candidate: CandidateId,
) -> Result<SealedBallot, BallotSealError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key.key));
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let mut plaintext = candidate.uuid().as_bytes().to_vec();
    let sealed = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| BallotSealError::Encrypt)?;
    plaintext.zeroize();
    Ok(SealedBallot {
        ciphertext: BallotCiphertext { bytes: sealed },
        nonce: nonce_bytes,
    })
}

/// Open a sealed ballot (tally path / voter verification after authorized opening).
///
/// # Errors
/// Returns decrypt or payload errors when the ciphertext is invalid.
pub fn open_candidate(
    key: &ElectionSealKey,
    sealed: &SealedBallot,
) -> Result<CandidateId, BallotSealError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key.key));
    let nonce = XNonce::from_slice(&sealed.nonce);
    let mut plaintext = cipher
        .decrypt(nonce, sealed.ciphertext.bytes.as_ref())
        .map_err(|_| BallotSealError::Decrypt)?;
    if plaintext.len() != 16 {
        plaintext.zeroize();
        return Err(BallotSealError::InvalidPayload);
    }
    let mut uuid_bytes = [0u8; 16];
    uuid_bytes.copy_from_slice(&plaintext);
    plaintext.zeroize();
    let uuid = uuid::Uuid::from_bytes(uuid_bytes);
    CandidateId::from_uuid(uuid).map_err(|_| BallotSealError::InvalidPayload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use votechain_core::CandidateId;

    #[test]
    fn round_trip_seal() {
        let key = ElectionSealKey::generate();
        let cuid = CandidateId::generate();
        let sealed = seal_candidate(&key, cuid).expect("seal");
        let opened = open_candidate(&key, &sealed).expect("open");
        assert_eq!(opened, cuid);
    }
}
