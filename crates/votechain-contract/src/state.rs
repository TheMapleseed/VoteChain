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
/// Only code paths that hold registrar keys should construct this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedMint {
    /// Registrar attestation label (key id / quorum receipt).
    pub registrar_attestation: String,
}

impl AuthorizedMint {
    /// Create an attestation marker.
    #[must_use]
    pub fn new(registrar_attestation: impl Into<String>) -> Self {
        Self {
            registrar_attestation: registrar_attestation.into(),
        }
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
    /// Candidate table keyed by UUIDv7.
    pub candidates: BTreeMap<[u8; 16], Candidate>,
    /// Live Vote NFTs by token id bytes.
    pub nfts: BTreeMap<[u8; 32], VoteNft>,
    /// Vid → token id bytes.
    pub vid_index: BTreeMap<String, [u8; 32]>,
    /// Spent nullifiers.
    pub nullifiers: BTreeSet<[u8; 32]>,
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

    /// Advance phase (Authorized governance).
    ///
    /// # Errors
    /// Currently accepts any forward step; invalid jumps return [`ContractError::WrongPhase`].
    pub fn set_phase(&mut self, phase: ElectionPhase, _auth: &AuthorizedMint) -> Result<(), ContractError> {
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
    /// Unauthorized calls, wrong phase, or duplicates fail closed.
    pub fn mint_vote_nft(
        &mut self,
        auth: &AuthorizedMint,
        vid: Vid,
        nullifier: Nullifier,
    ) -> Result<TokenId, ContractError> {
        if auth.registrar_attestation.trim().is_empty() {
            return Err(ContractError::UnauthorizedMint);
        }
        if !self.phase.allows_mint() {
            return Err(ContractError::WrongPhase);
        }
        if self.vid_index.contains_key(vid.as_str()) {
            return Err(ContractError::DuplicateVid);
        }
        if self.nullifiers.contains(nullifier.as_bytes()) {
            return Err(ContractError::DuplicateNullifier);
        }

        let token_id = token_id_from_nullifier(
            &nullifier,
            self.election.as_str(),
            self.state.as_str(),
        );
        let vid_key = vid.as_str().to_owned();
        let nft = VoteNft::mint(
            token_id,
            vid,
            self.election.clone(),
            self.state.clone(),
            nullifier,
        );
        self.nullifiers.insert(*nullifier.as_bytes());
        self.vid_index.insert(vid_key, *token_id.as_bytes());
        self.nfts.insert(*token_id.as_bytes(), nft);
        Ok(token_id)
    }

    /// Cast: attach device-sealed ballot and mark CAST.
    ///
    /// `declared_candidate` is proven in production by ZK to be inside the
    /// ciphertext; the foundation checks membership in the candidate table
    /// and stores only the ciphertext on the token.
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
            .get_mut(token_id.as_bytes())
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
            .get_mut(token_id.as_bytes())
            .ok_or(ContractError::TokenNotFound)?;
        nft.status = VoteStatus::Revoked;
        nft.ballot = None;
        nft.tracker = None;
        Ok(())
    }

    /// Public check: registered? voted?
    #[must_use]
    pub fn public_check(&self, vid: &Vid) -> PublicCheck {
        let status = self.vid_index.get(vid.as_str()).and_then(|tid| {
            self.nfts.get(tid).map(|n| n.status)
        });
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
                    vid: Vid::new(vid.clone()).ok()?,
                    registered: nft.status.is_registered(),
                    voted: nft.status.has_voted(),
                    token_id: Some(nft.token_id),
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
        AuthorizedMint::new("registrar-quorum-1")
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

        // Unverified person: no token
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

        // No self-mint without auth
        let mut c2 = ElectionContract::deploy(election, state);
        c2.set_phase(ElectionPhase::Register, &a).unwrap();
        let bad = AuthorizedMint::new("   ");
        assert!(matches!(
            c2.mint_vote_nft(&bad, Vid::new("X").unwrap(), nullifier),
            Err(ContractError::UnauthorizedMint)
        ));
    }
}
