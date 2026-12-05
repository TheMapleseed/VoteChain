//! Localhost Authorized → Public sync and push-ingest integration tests.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use votechain_contract::ElectionContract;
use votechain_core::{ElectionId, ElectionPhase, StateId, Vid};
use votechain_crypto::derive_nullifier;
use votechain_ecc::ErasureCodec;
use votechain_ledger::{AnKeypair, AnVerifier, Block, BlockPayload, ChainStore, Tx, GENESIS_PREV};
use votechain_net::{dial_and_exchange, serve_peer, sync_from_peer, NetMessage, ServeCtx};

fn serve_ctx(
    store: Arc<ChainStore>,
    contract: ElectionContract,
    verifier: AnVerifier,
    codec: ErasureCodec,
) -> ServeCtx {
    ServeCtx {
        store,
        contract: Arc::new(Mutex::new(contract)),
        verifier: Arc::new(verifier),
        codec: Arc::new(codec),
    }
}

#[tokio::test]
async fn authorized_proposes_public_syncs_and_checks() {
    let an_dir = tempdir().unwrap();
    let pn_dir = tempdir().unwrap();

    let kp = AnKeypair::generate("an-1");
    let verifier = AnVerifier::new(1, vec![("an-1".into(), kp.verifying_key_bytes())]);
    let codec = ErasureCodec::state_small().unwrap();

    let an_store = Arc::new(ChainStore::open(an_dir.path().join("chain.redb")).unwrap());
    let mut an_contract = ElectionContract::deploy(
        ElectionId::new("2026-general").unwrap(),
        StateId::new("TX").unwrap(),
    );

    let genesis = Block::propose(
        0,
        GENESIS_PREV,
        BlockPayload {
            txs: vec![Tx::SetPhase {
                phase: ElectionPhase::Register,
                attestation: "genesis:an-1".into(),
            }],
        },
        &kp,
        &codec,
    )
    .unwrap();
    an_store
        .append_block(&genesis, &mut an_contract, &verifier, &codec)
        .unwrap();

    let nullifier = derive_nullifier(
        b"citizen-secret",
        &ElectionId::new("2026-general").unwrap(),
        &StateId::new("TX").unwrap(),
    );
    let tip = an_store.get_header(0).unwrap().hash();
    let mint = Block::propose(
        1,
        tip,
        BlockPayload {
            txs: vec![Tx::MintVoteNft {
                vid: Vid::new("TX-10001").unwrap(),
                nullifier,
                attestation: "mint:an-1".into(),
            }],
        },
        &kp,
        &codec,
    )
    .unwrap();
    an_store
        .append_block(&mint, &mut an_contract, &verifier, &codec)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let ctx = serve_ctx(
        Arc::clone(&an_store),
        an_contract,
        verifier.clone(),
        ErasureCodec::state_small().unwrap(),
    );
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let _ = serve_peer(stream, ctx).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let pn_store = ChainStore::open(pn_dir.path().join("chain.redb")).unwrap();
    let mut pn_contract = ElectionContract::deploy(
        ElectionId::new("2026-general").unwrap(),
        StateId::new("TX").unwrap(),
    );
    let peer = addr.to_string();
    let applied = sync_from_peer(&peer, &pn_store, &mut pn_contract, &verifier, &codec)
        .await
        .unwrap();
    assert_eq!(applied, 2);
    assert_eq!(pn_store.tip_height().unwrap(), Some(1));

    let check = pn_contract.public_check(&Vid::new("TX-10001").unwrap());
    assert!(check.registered);
    assert!(!check.voted);

    let ghost = pn_contract.public_check(&Vid::new("TX-99999").unwrap());
    assert!(!ghost.registered);
}

#[tokio::test]
async fn new_block_push_is_ingested_by_peer() {
    let an_dir = tempdir().unwrap();
    let pn_dir = tempdir().unwrap();

    let kp = AnKeypair::generate("an-1");
    let verifier = AnVerifier::new(1, vec![("an-1".into(), kp.verifying_key_bytes())]);
    let codec = ErasureCodec::state_small().unwrap();

    let an_store = ChainStore::open(an_dir.path().join("chain.redb")).unwrap();
    let mut an_contract = ElectionContract::deploy(
        ElectionId::new("2026-general").unwrap(),
        StateId::new("TX").unwrap(),
    );
    let genesis = Block::propose(
        0,
        GENESIS_PREV,
        BlockPayload {
            txs: vec![Tx::SetPhase {
                phase: ElectionPhase::Register,
                attestation: "genesis:an-1".into(),
            }],
        },
        &kp,
        &codec,
    )
    .unwrap();
    an_store
        .append_block(&genesis, &mut an_contract, &verifier, &codec)
        .unwrap();

    let pn_store = Arc::new(ChainStore::open(pn_dir.path().join("chain.redb")).unwrap());
    let pn_contract = ElectionContract::deploy(
        ElectionId::new("2026-general").unwrap(),
        StateId::new("TX").unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx = serve_ctx(
        Arc::clone(&pn_store),
        pn_contract,
        verifier.clone(),
        ErasureCodec::state_small().unwrap(),
    );
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let _ = serve_peer(stream, ctx).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let resp = dial_and_exchange(
        &addr.to_string(),
        NetMessage::NewBlock {
            block: genesis.clone(),
        },
    )
    .await
    .unwrap();
    match resp {
        NetMessage::Tip { height: Some(0) } => {}
        other => panic!("unexpected reply: {other:?}"),
    }
    assert_eq!(pn_store.tip_height().unwrap(), Some(0));
    let loaded = pn_store.get_contract().unwrap().expect("contract");
    assert_eq!(loaded.phase, ElectionPhase::Register);
}
