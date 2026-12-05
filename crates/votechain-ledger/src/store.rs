//! On-disk chain store backed by redb.

use std::path::Path;
use std::sync::Arc;

use redb::{Database, TableDefinition};
use votechain_contract::ElectionContract;
use votechain_ecc::ErasureCodec;

use crate::apply::apply_block_txs;
use crate::block::{Block, BlockHeader, GENESIS_PREV};
use crate::sign::AnVerifier;
use crate::LedgerError;

const HEADERS: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("headers");
const PAYLOADS: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("payloads");
const SHARES: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("shares");
const META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const TIP_KEY: &str = "tip_height";
const CONTRACT_KEY: &str = "contract";

/// Persistent chain + contract snapshot.
pub struct ChainStore {
    db: Arc<Database>,
}

impl ChainStore {
    /// Open or create a database at `path`.
    ///
    /// # Errors
    /// Returns store errors when the DB cannot be opened.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent).map_err(|e| LedgerError::Store(e.to_string()))?;
        }
        let db = Database::create(path.as_ref()).map_err(|e| LedgerError::Store(e.to_string()))?;
        let store = Self { db: Arc::new(db) };
        store.init_tables()?;
        Ok(store)
    }

    fn init_tables(&self) -> Result<(), LedgerError> {
        let txn = self.db.begin_write()?;
        {
            let _headers = txn.open_table(HEADERS)?;
            let _payloads = txn.open_table(PAYLOADS)?;
            let _shares = txn.open_table(SHARES)?;
            let _meta = txn.open_table(META)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Current tip height, if any block exists.
    ///
    /// # Errors
    /// Returns store errors.
    pub fn tip_height(&self) -> Result<Option<u64>, LedgerError> {
        let txn = self.db.begin_read().map_err(|e| LedgerError::Store(e.to_string()))?;
        let meta = txn.open_table(META).map_err(|e| LedgerError::Store(e.to_string()))?;
        match meta.get(TIP_KEY).map_err(|e| LedgerError::Store(e.to_string()))? {
            Some(v) => {
                let bytes = v.value();
                if bytes.len() != 8 {
                    return Err(LedgerError::Store("corrupt tip height".into()));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(bytes);
                Ok(Some(u64::from_le_bytes(arr)))
            }
            None => Ok(None),
        }
    }

    /// Load header at height.
    ///
    /// # Errors
    /// Returns not-found or codec errors.
    pub fn get_header(&self, height: u64) -> Result<BlockHeader, LedgerError> {
        let txn = self.db.begin_read().map_err(|e| LedgerError::Store(e.to_string()))?;
        let headers = txn.open_table(HEADERS).map_err(|e| LedgerError::Store(e.to_string()))?;
        let entry = headers
            .get(height)
            .map_err(|e| LedgerError::Store(e.to_string()))?
            .ok_or_else(|| LedgerError::NotFound(format!("header {height}")))?;
        Ok(bincode::deserialize(entry.value())?)
    }

    /// Load full block at height.
    ///
    /// # Errors
    /// Returns not-found or codec errors.
    pub fn get_block(&self, height: u64) -> Result<Block, LedgerError> {
        let txn = self.db.begin_read().map_err(|e| LedgerError::Store(e.to_string()))?;
        let headers = txn.open_table(HEADERS).map_err(|e| LedgerError::Store(e.to_string()))?;
        let payloads = txn.open_table(PAYLOADS).map_err(|e| LedgerError::Store(e.to_string()))?;
        let shares = txn.open_table(SHARES).map_err(|e| LedgerError::Store(e.to_string()))?;
        let header_bytes = headers
            .get(height)
            .map_err(|e| LedgerError::Store(e.to_string()))?
            .ok_or_else(|| LedgerError::NotFound(format!("header {height}")))?;
        let payload_bytes = payloads
            .get(height)
            .map_err(|e| LedgerError::Store(e.to_string()))?
            .ok_or_else(|| LedgerError::NotFound(format!("payload {height}")))?;
        let share_bytes = shares
            .get(height)
            .map_err(|e| LedgerError::Store(e.to_string()))?
            .ok_or_else(|| LedgerError::NotFound(format!("shares {height}")))?;
        Ok(Block {
            header: bincode::deserialize(header_bytes.value())?,
            payload: bincode::deserialize(payload_bytes.value())?,
            shares: bincode::deserialize(share_bytes.value())?,
        })
    }

    /// Persist contract snapshot.
    ///
    /// # Errors
    /// Returns store/codec errors.
    pub fn put_contract(&self, contract: &ElectionContract) -> Result<(), LedgerError> {
        let bytes = bincode::serialize(contract)?;
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            meta.insert(CONTRACT_KEY, bytes.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Load contract snapshot if present.
    ///
    /// # Errors
    /// Returns store/codec errors.
    pub fn get_contract(&self) -> Result<Option<ElectionContract>, LedgerError> {
        let txn = self.db.begin_read().map_err(|e| LedgerError::Store(e.to_string()))?;
        let meta = txn.open_table(META).map_err(|e| LedgerError::Store(e.to_string()))?;
        match meta.get(CONTRACT_KEY).map_err(|e| LedgerError::Store(e.to_string()))? {
            Some(v) => Ok(Some(bincode::deserialize(v.value())?)),
            None => Ok(None),
        }
    }

    /// Validate and append a block; update contract snapshot.
    ///
    /// # Errors
    /// Returns validation or store errors.
    pub fn append_block(
        &self,
        block: &Block,
        contract: &mut ElectionContract,
        verifier: &AnVerifier,
        codec: &ErasureCodec,
    ) -> Result<(), LedgerError> {
        let tip = self.tip_height()?;
        let (expected_height, expected_prev) = match tip {
            None => (0, GENESIS_PREV),
            Some(h) => {
                let prev = self.get_header(h)?;
                (h + 1, prev.hash())
            }
        };
        block.validate(&expected_prev, expected_height, verifier, codec)?;
        apply_block_txs(contract, &block.payload)?;

        let header_bytes = bincode::serialize(&block.header)?;
        let payload_bytes = bincode::serialize(&block.payload)?;
        let share_bytes = bincode::serialize(&block.shares)?;
        let contract_bytes = bincode::serialize(contract)?;
        let tip_bytes = expected_height.to_le_bytes();

        let txn = self.db.begin_write()?;
        {
            let mut headers = txn.open_table(HEADERS)?;
            let mut payloads = txn.open_table(PAYLOADS)?;
            let mut shares = txn.open_table(SHARES)?;
            let mut meta = txn.open_table(META)?;
            headers.insert(expected_height, header_bytes.as_slice())?;
            payloads.insert(expected_height, payload_bytes.as_slice())?;
            shares.insert(expected_height, share_bytes.as_slice())?;
            meta.insert(TIP_KEY, tip_bytes.as_slice())?;
            meta.insert(CONTRACT_KEY, contract_bytes.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::AnKeypair;
    use crate::tx::Tx;
    use crate::BlockPayload;
    use tempfile::tempdir;
    use votechain_contract::{AuthorizedMint, ElectionContract};
    use votechain_core::{ElectionId, ElectionPhase, StateId};
    use votechain_ecc::ErasureCodec;

    #[test]
    fn append_two_blocks_and_reject_bad_prev() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path().join("chain.redb")).unwrap();
        let codec = ErasureCodec::state_small().unwrap();
        let kp = AnKeypair::generate("an-1");
        let verifier = AnVerifier::new(1, vec![("an-1".into(), kp.verifying_key_bytes())]);
        let mut contract =
            ElectionContract::deploy(ElectionId::new("e").unwrap(), StateId::new("TX").unwrap());

        let genesis = Block::propose(
            0,
            GENESIS_PREV,
            BlockPayload {
                txs: vec![Tx::SetPhase {
                    phase: ElectionPhase::Register,
                    attestation: "registrar".into(),
                }],
            },
            &kp,
            &codec,
        )
        .unwrap();
        store
            .append_block(&genesis, &mut contract, &verifier, &codec)
            .unwrap();
        assert_eq!(contract.phase, ElectionPhase::Register);

        let tip = store.get_header(0).unwrap().hash();
        let second = Block::propose(
            1,
            tip,
            BlockPayload { txs: vec![] },
            &kp,
            &codec,
        )
        .unwrap();
        store
            .append_block(&second, &mut contract, &verifier, &codec)
            .unwrap();
        assert_eq!(store.tip_height().unwrap(), Some(1));

        let bad = Block::propose(
            2,
            GENESIS_PREV,
            BlockPayload { txs: vec![] },
            &kp,
            &codec,
        )
        .unwrap();
        let err = store
            .append_block(&bad, &mut contract, &verifier, &codec)
            .unwrap_err();
        assert!(matches!(err, LedgerError::Validation(_)));

        // ECC recovery path covered inside validate.
        let loaded = store.get_block(0).unwrap();
        loaded
            .validate(&GENESIS_PREV, 0, &verifier, &codec)
            .unwrap();
        let _ = AuthorizedMint::new("x").expect("auth");
    }
}
