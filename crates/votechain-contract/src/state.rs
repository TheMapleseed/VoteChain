//! Election contract storage and transitions.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use votechain_core::{
    BallotCiphertext, Candidate, CandidateId, ElectionId, ElectionPhase, Nullifier, StateId,
    TokenId, Tracker, Vid, VoteNft, VoteStatus,
};
use votechain_crypto::{token_id_from_nullifier, tracker_from_cast};

use crate::{ContractError, DirectoryEntry, PublicCheck};

/// Capability proving an Authorized Node approved a mint/revoke.
///
/// Only constructed via [`AuthorizedMint::new`] with a non-empty attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedMint {
    /// Registrar attestation label (key id / quorum receipt).
    registrar_attestation: String,
}

impl AuthorizedMint {
    /// Create an attestation marker.
    ///
    /// # Errors
    /// Returns [`ContractError::UnauthorizedMint`] when the attestation is empty.
    pub fn new(registrar_attestation: impl Into<String>) -> Result<Self, ContractError> {
        let registrar_attestation = registrar_attestation.into();
        if registrar_attestation.trim().is_empty() {
            return Err(ContractError::UnauthorizedMint);
        }
        Ok(Self {
            registrar_attestation,
        })
    }

    /// Borrow the attestation string.
    #[must_use]
    pub fn attestation(&self) -> &str {
        &self.registrar_attestation
    }
}

/// On-chain election contract state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ElectionContract {
    /// Election id.
    pub election: ElectionId,
    /// State shard.
    pub state: StateId,
    /// Current phase.
    pub phase: ElectionPhase,
    /// Candidate table keyed by UUIDv7 bytes.
    pub candidates: BTreeMap<[u8; 16], Candidate>,
    /// Live Vote NFTs by token id.
    pub nfts: BTreeMap<TokenId, VoteNft>,
    /// Vid → token id.
    pub vid_index: BTreeMap<Vid, TokenId>,
    /// Spent nullifiers.
    pub nullifiers: BTreeSet<Nullifier>,
    /// Tally buckets after opening (cuid bytes → count).
    pub tally: BTreeMap<[u8; 16], u64>,
}

impl ElectionContract {
    /// Deploy a new contract in SETUP with an empty candidate table.
    #[must_use]
    pub fn deploy(election: ElectionId, state: StateId) -> Self {
        Self {
            election,
            state,
            phase: ElectionPhase::Setup,
            candidates: BTreeMap::new(),
            nfts: BTreeMap::new(),
            vid_index: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            tally: BTreeMap::new(),
        }
    }

    /// Advance phase forward only (Authorized governance).
    ///
    /// # Errors
    /// Returns [`ContractError::WrongPhase`] when `phase` is not strictly later.
    pub fn set_phase(
        &mut self,
        phase: ElectionPhase,
        _auth: &AuthorizedMint,
    ) -> Result<(), ContractError> {
        if !self.phase.can_advance_to(phase) {
            return Err(ContractError::WrongPhase);
        }
        self.phase = phase;
        Ok(())
    }

    /// Publish a candidate (UUIDv7) before OPEN.
    ///
    /// # Errors
    /// Fails outside SETUP/REGISTER or on duplicate id.
    pub fn add_candidate(
        &mut self,
        candidate: Candidate,
        _auth: &AuthorizedMint,
    ) -> Result<(), ContractError> {
        if !matches!(self.phase, ElectionPhase::Setup | ElectionPhase::Register) {
            return Err(ContractError::WrongPhase);
        }
        let key = *candidate.id.uuid().as_bytes();
        if self.candidates.contains_key(&key) {
            return Err(ContractError::DuplicateCandidate);
        }
        self.tally.insert(key, 0);
        self.candidates.insert(key, candidate);
        Ok(())
    }

    /// Mint a soulbound Vote NFT — Authorized Nodes only.
    ///
    /// # Errors
    /// Wrong phase or duplicates fail closed.
    pub fn mint_vote_nft(
        &mut self,
        _auth: &AuthorizedMint,
        vid: Vid,
        nullifier: Nullifier,
    ) -> Result<TokenId, ContractError> {
        if !self.phase.allows_mint() {
            return Err(ContractError::WrongPhase);
        }
        if self.vid_index.contains_key(&vid) {
            return Err(ContractError::DuplicateVid);
        }
        if self.nullifiers.contains(&nullifier) {
            return Err(ContractError::DuplicateNullifier);
        }

        let token_id = token_id_from_nullifier(
            &nullifier,
            self.election.as_str(),
            self.state.as_str(),
        );
        let nft = VoteNft::mint(
            token_id,
            vid.clone(),
            self.election.clone(),
            self.state.clone(),
            nullifier,
        );
        self.nullifiers.insert(nullifier);
        self.vid_index.insert(vid, token_id);
        self.nfts.insert(token_id, nft);
        Ok(token_id)
    }

    /// Cast: attach device-sealed ballot and mark CAST.
    ///
    /// # Errors
    /// Wrong phase, missing token, or unknown candidate fail closed.
    pub fn cast_vote(
        &mut self,
        token_id: &TokenId,
        ballot: BallotCiphertext,
        declared_candidate: CandidateId,
    ) -> Result<Tracker, ContractError> {
        if !self.phase.allows_cast() {
            return Err(ContractError::WrongPhase);
        }
        if !self.candidates.contains_key(declared_candidate.uuid().as_bytes()) {
            return Err(ContractError::UnknownCandidate);
        }
        let nft = self
            .nfts
            .get_mut(token_id)
            .ok_or(ContractError::TokenNotFound)?;
        if nft.status != VoteStatus::Eligible {
            return Err(ContractError::NotEligible);
        }
        let tracker = tracker_from_cast(&ballot.bytes, b"receipt", token_id);
        nft.status = VoteStatus::Cast;
        nft.ballot = Some(ballot);
        nft.tracker = Some(tracker);
        Ok(tracker)
    }

    /// Revoke a token (Authorized Nodes).
    ///
    /// # Errors
    /// Missing token fails closed.
    pub fn revoke(
        &mut self,
        _auth: &AuthorizedMint,
        token_id: &TokenId,
    ) -> Result<(), ContractError> {
        let nft = self
            .nfts
            .get_mut(token_id)
            .ok_or(ContractError::TokenNotFound)?;
        nft.status = VoteStatus::Revoked;
        nft.ballot = None;
        nft.tracker = None;
        Ok(())
    }

    /// Public check: registered? voted?
    #[must_use]
    pub fn public_check(&self, vid: &Vid) -> PublicCheck {
        let status = self
            .vid_index
            .get(vid)
            .and_then(|tid| self.nfts.get(tid).map(|n| n.status));
        PublicCheck::from_status(status)
    }

    /// Directory snapshot for bulk audit.
    #[must_use]
    pub fn directory(&self) -> Vec<DirectoryEntry> {
        self.vid_index
            .iter()
            .filter_map(|(vid, tid)| {
                let nft = self.nfts.get(tid)?;
                Some(DirectoryEntry {
                    vid: vid.clone(),
                    registered: nft.status.is_registered(),
                    voted: nft.status.has_voted(),
                    token_id: Some(*tid),
                })
            })
            .collect()
    }

    /// After authorized opening, increment the tally bucket for a cuid.
    ///
    /// # Errors
    /// Unknown candidate fails closed.
    pub fn tally_open_one(
        &mut self,
        _auth: &AuthorizedMint,
        candidate: CandidateId,
    ) -> Result<u64, ContractError> {
        let key = *candidate.uuid().as_bytes();
        let slot = self
            .tally
            .get_mut(&key)
            .ok_or(ContractError::UnknownCandidate)?;
        *slot = slot.saturating_add(1);
        Ok(*slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use votechain_core::{Candidate, ContestId};
    use votechain_crypto::derive_nullifier;

    fn auth() -> AuthorizedMint {
        AuthorizedMint::new("registrar-quorum-1").expect("auth")
    }

    #[test]
    fn rejects_empty_attestation() {
        assert!(matches!(
            AuthorizedMint::new("   "),
            Err(ContractError::UnauthorizedMint)
        ));
    }

    #[test]
    fn rejects_backward_phase() {
        let mut contract = ElectionContract::deploy(
            ElectionId::new("e").unwrap(),
            StateId::new("TX").unwrap(),
        );
        let a = auth();
        contract.set_phase(ElectionPhase::Register, &a).unwrap();
        assert!(matches!(
            contract.set_phase(ElectionPhase::Setup, &a),
            Err(ContractError::WrongPhase)
        ));
    }

    #[test]
    fn mint_cast_and_public_check() {
        let election = ElectionId::new("2026-general").unwrap();
        let state = StateId::new("TX").unwrap();
        let mut contract = ElectionContract::deploy(election.clone(), state.clone());
        let a = auth();
        contract.set_phase(ElectionPhase::Register, &a).unwrap();

        let cuid = CandidateId::generate();
        let candidate = Candidate::new(
            cuid,
            "Ada Lovelace",
            ContestId::new("US-House-TX-37").unwrap(),
        )
        .unwrap();
        contract.add_candidate(candidate, &a).unwrap();

        let vid = Vid::new("TX-10001").unwrap();
        let nullifier = derive_nullifier(b"citizen-secret", &election, &state);
        let token = contract.mint_vote_nft(&a, vid.clone(), nullifier).unwrap();

        let check = contract.public_check(&vid);
        assert!(check.registered);
        assert!(!check.voted);

        let ghost = Vid::new("TX-99999").unwrap();
        let ghost_check = contract.public_check(&ghost);
        assert!(!ghost_check.registered);
        assert!(!ghost_check.voted);

        contract.set_phase(ElectionPhase::Open, &a).unwrap();
        let tracker = contract
            .cast_vote(
                &token,
                BallotCiphertext {
                    bytes: vec![1, 2, 3],
                },
                cuid,
            )
            .unwrap();
        assert_ne!(tracker.as_bytes(), &[0u8; 32]);

        let after = contract.public_check(&vid);
        assert!(after.registered);
        assert!(after.voted);
    }
}
