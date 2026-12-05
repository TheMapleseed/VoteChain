//! Node runtime: store, listen, sync, propose.

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::Mutex;
use votechain_contract::ElectionContract;
use votechain_core::{ElectionId, ElectionPhase, StateId, Vid};
use votechain_ecc::ErasureCodec;
use votechain_ledger::{
    AnKeypair, AnVerifier, Block, BlockPayload, ChainStore, Tx, GENESIS_PREV,
};
use votechain_net::{
    apply_fetched_blocks, dial_and_exchange, fetch_blocks_from_peer, serve_peer, NetMessage,
    ServeCtx,
};

use crate::config::{NodeConfig, NodeRole};

/// Shared node state.
pub struct NodeState {
    cfg: NodeConfig,
    store: Arc<ChainStore>,
    contract: Arc<Mutex<ElectionContract>>,
    codec: Arc<ErasureCodec>,
    verifier: Arc<AnVerifier>,
    keypair: Option<AnKeypair>,
}

impl NodeState {
    /// Open store, load or deploy contract, load/create keys.
    ///
    /// # Errors
    /// Returns boxed errors from IO/ledger.
    pub fn open(mut cfg: NodeConfig) -> Result<Self, Box<dyn std::error::Error>> {
        std::fs::create_dir_all(cfg.data_dir())?;
        let db_path = cfg.data_dir().join("chain.redb");
        let store = Arc::new(ChainStore::open(&db_path)?);
        let codec = Arc::new(ErasureCodec::state_small()?);

        let keypair = if cfg.role() == NodeRole::Authorized {
            Some(load_or_create_keypair(&cfg)?)
        } else {
            None
        };
        // Do not retain hex signing seeds in long-lived config.
        cfg.clear_an_secret();

        let verifier = Arc::new(build_verifier(&cfg, keypair.as_ref())?);

        let contract = if let Some(c) = store.get_contract()? {
            c
        } else {
            let election = ElectionId::new(cfg.election())?;
            let state = StateId::new(cfg.state())?;
            let c = ElectionContract::deploy(election, state);
            store.put_contract(&c)?;
            c
        };

        Ok(Self {
            cfg,
            store,
            contract: Arc::new(Mutex::new(contract)),
            codec,
            verifier,
            keypair,
        })
    }

    /// Borrow loaded configuration (secrets already cleared).
    #[must_use]
    pub fn config(&self) -> &NodeConfig {
        &self.cfg
    }

    /// Run listener and periodic peer sync (blocks forever).
    ///
    /// # Errors
    /// Returns listen/accept errors.
    pub async fn run(self: Arc<Self>) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(self.cfg.listen()).await?;
        println!("listening on {}", self.cfg.listen());

        let sync_state = Arc::clone(&self);
        tokio::spawn(async move {
            loop {
                if let Err(e) = sync_state.sync_all_peers().await {
                    eprintln!("sync: {e}");
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        loop {
            let (stream, addr) = listener.accept().await?;
            let ctx = self.serve_ctx();
            tokio::spawn(async move {
                if let Err(e) = serve_peer(stream, ctx).await {
                    eprintln!("peer {addr}: {e}");
                }
            });
        }
    }

    fn serve_ctx(&self) -> ServeCtx {
        ServeCtx {
            store: Arc::clone(&self.store),
            contract: Arc::clone(&self.contract),
            verifier: Arc::clone(&self.verifier),
            codec: Arc::clone(&self.codec),
        }
    }

    async fn sync_all_peers(&self) -> Result<(), Box<dyn std::error::Error>> {
        for peer in self.cfg.peers() {
            let local_tip = self.store.tip_height()?;
            // Network I/O without holding the contract lock.
            let blocks = fetch_blocks_from_peer(peer, local_tip).await?;
            if blocks.is_empty() {
                continue;
            }
            let mut contract = self.contract.lock().await;
            let applied = apply_fetched_blocks(
                &self.store,
                &mut contract,
                &self.verifier,
                &self.codec,
                &blocks,
            )?;
            if applied > 0 {
                println!("synced {applied} block(s) from {peer}");
            }
        }
        Ok(())
    }

    /// Propose genesis: SetPhase(Register).
    ///
    /// # Errors
    /// Requires authorized key and empty chain.
    pub async fn propose_genesis(&self) -> Result<u64, Box<dyn std::error::Error>> {
        let keypair = self
            .keypair
            .as_ref()
            .ok_or("propose-genesis requires authorized role")?;
        if self.store.tip_height()?.is_some() {
            return Err("chain already has blocks".into());
        }
        let payload = BlockPayload {
            txs: vec![Tx::SetPhase {
                phase: ElectionPhase::Register,
                attestation: format!("genesis:{}", keypair.node_id),
            }],
        };
        let block = Block::propose(0, GENESIS_PREV, payload, keypair, &self.codec)?;
        {
            let mut contract = self.contract.lock().await;
            self.store
                .append_block(&block, &mut contract, &self.verifier, &self.codec)?;
        }
        self.broadcast_block(&block).await;
        Ok(0)
    }

    /// Propose a payload as the next block (authorized).
    ///
    /// # Errors
    /// Requires authorized key.
    pub async fn propose_txs(&self, txs: Vec<Tx>) -> Result<u64, Box<dyn std::error::Error>> {
        let keypair = self
            .keypair
            .as_ref()
            .ok_or("propose requires authorized role")?;
        let (height, prev) = match self.store.tip_height()? {
            None => (0, GENESIS_PREV),
            Some(h) => (h + 1, self.store.get_header(h)?.hash()),
        };
        let block = Block::propose(height, prev, BlockPayload { txs }, keypair, &self.codec)?;
        {
            let mut contract = self.contract.lock().await;
            self.store
                .append_block(&block, &mut contract, &self.verifier, &self.codec)?;
        }
        self.broadcast_block(&block).await;
        Ok(height)
    }

    async fn broadcast_block(&self, block: &Block) {
        let msg = NetMessage::NewBlock {
            block: block.clone(),
        };
        for peer in self.cfg.peers() {
            let _ = dial_and_exchange(peer, msg.clone()).await;
        }
    }

    /// Print public_check for a vid.
    pub async fn check_vid(&self, vid: &str) -> Result<(), Box<dyn std::error::Error>> {
        let vid = Vid::new(vid)?;
        let _ = self.sync_all_peers().await;
        let contract = self.contract.lock().await;
        let check = contract.public_check(&vid);
        println!(
            "vid={vid} registered={} voted={}",
            check.registered, check.voted
        );
        Ok(())
    }

    /// Look up the token id for a registered vid, if present.
    pub async fn token_for_vid(
        &self,
        vid: &Vid,
    ) -> Result<Option<votechain_core::TokenId>, Box<dyn std::error::Error>> {
        let contract = self.contract.lock().await;
        Ok(contract.vid_index.get(vid).copied())
    }
}

fn load_or_create_keypair(cfg: &NodeConfig) -> Result<AnKeypair, Box<dyn std::error::Error>> {
    let key_path = cfg.data_dir().join("an.secret");
    if let Some(hex_secret) = cfg.an_secret_hex() {
        let bytes = parse_secret32(hex_secret)?;
        return Ok(AnKeypair::from_bytes(cfg.node_id(), bytes));
    }
    if key_path.exists() {
        let hex_secret = std::fs::read_to_string(&key_path)?;
        let bytes = parse_secret32(hex_secret.trim())?;
        return Ok(AnKeypair::from_bytes(cfg.node_id(), bytes));
    }
    let kp = AnKeypair::generate(cfg.node_id());
    let secret = kp.secret_bytes();
    std::fs::write(&key_path, hex::encode(secret))?;
    let pub_path = cfg.data_dir().join("an.pubkey");
    std::fs::write(&pub_path, kp.verifying_key_hex())?;
    println!(
        "generated AN key for {}; pubkey={}",
        cfg.node_id(),
        kp.verifying_key_hex()
    );
    Ok(kp)
}

fn parse_secret32(hex_secret: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let v = hex::decode(hex_secret)?;
    if v.len() != 32 {
        return Err("an secret must be 32 bytes hex".into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&v);
    Ok(arr)
}

fn build_verifier(
    cfg: &NodeConfig,
    local: Option<&AnKeypair>,
) -> Result<AnVerifier, Box<dyn std::error::Error>> {
    let mut keys = Vec::new();
    for (id, pk_hex) in cfg.trusted_ans() {
        let bytes = hex::decode(pk_hex)?;
        if bytes.len() != 32 {
            return Err(format!("trusted AN pubkey for {id} must be 32 bytes").into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        keys.push((id.clone(), arr));
    }
    if keys.is_empty()
        && let Some(kp) = local
    {
        keys.push((kp.node_id.clone(), kp.verifying_key_bytes()));
    }
    if keys.is_empty() {
        return Err(
            "no trusted_ans configured (public nodes need trusted AN pubkeys in KDL)".into(),
        );
    }
    Ok(AnVerifier::new(cfg.quorum(), keys))
}
