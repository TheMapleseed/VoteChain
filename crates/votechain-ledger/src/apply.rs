//! Apply block transactions to an [`ElectionContract`].

use votechain_contract::{AuthorizedMint, ElectionContract};

use crate::block::BlockPayload;
use crate::tx::Tx;
use crate::LedgerError;

/// Apply all txs in order against `contract`.
///
/// # Errors
/// Returns the first contract error encountered.
pub fn apply_block_txs(
    contract: &mut ElectionContract,
    payload: &BlockPayload,
) -> Result<(), LedgerError> {
    for tx in &payload.txs {
        apply_tx(contract, tx)?;
    }
    Ok(())
}

fn apply_tx(contract: &mut ElectionContract, tx: &Tx) -> Result<(), LedgerError> {
    match tx {
        Tx::SetPhase {
            phase,
            attestation,
        } => {
            let auth = AuthorizedMint::new(attestation.as_str())?;
            contract.set_phase(*phase, &auth)?;
        }
        Tx::AddCandidate {
            candidate,
            attestation,
        } => {
            let auth = AuthorizedMint::new(attestation.as_str())?;
            contract.add_candidate(candidate.clone(), &auth)?;
        }
        Tx::MintVoteNft {
            vid,
            nullifier,
            attestation,
        } => {
            let auth = AuthorizedMint::new(attestation.as_str())?;
            contract.mint_vote_nft(&auth, vid.clone(), *nullifier)?;
        }
        Tx::CastVote {
            token_id,
            ballot,
            candidate,
        } => {
            contract.cast_vote(token_id, ballot.clone(), *candidate)?;
        }
        Tx::Revoke {
            token_id,
            attestation,
        } => {
            let auth = AuthorizedMint::new(attestation.as_str())?;
            contract.revoke(&auth, token_id)?;
        }
    }
    Ok(())
}
