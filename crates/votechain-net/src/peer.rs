//! Peer dial / serve helpers for tip sync.

use std::io;
use std::sync::Arc;

use tokio::net::TcpStream;
use votechain_contract::ElectionContract;
use votechain_ecc::ErasureCodec;
use votechain_ledger::{AnVerifier, Block, ChainStore};

use crate::frame::{read_frame, write_frame};
use crate::message::NetMessage;

/// Handle a single accepted connection (request/response).
///
/// # Errors
/// Returns I/O errors.
pub async fn serve_peer(mut stream: TcpStream, store: Arc<ChainStore>) -> io::Result<()> {
    loop {
        let msg = match read_frame(&mut stream).await {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let reply = match msg {
            // Push announce is acknowledged; peers primarily sync via GetTip/GetBlock.
            NetMessage::GetTip | NetMessage::NewBlock { .. } => NetMessage::Tip {
                height: store.tip_height().ok().flatten(),
            },
            NetMessage::GetBlock { height } => match store.get_block(height) {
                Ok(block) => NetMessage::Block { block },
                Err(e) => NetMessage::Error {
                    message: e.to_string(),
                },
            },
            NetMessage::Tip { .. } | NetMessage::Block { .. } | NetMessage::Error { .. } => {
                NetMessage::Error {
                    message: "unexpected message for server".into(),
                }
            }
        };
        write_frame(&mut stream, &reply).await?;
    }
}

/// Dial `addr`, exchange one request, return the response.
///
/// # Errors
/// Returns I/O errors.
pub async fn dial_and_exchange(addr: &str, request: NetMessage) -> io::Result<NetMessage> {
    let mut stream = TcpStream::connect(addr).await?;
    write_frame(&mut stream, &request).await?;
    read_frame(&mut stream).await
}

async fn exchange_on(
    stream: &mut TcpStream,
    request: NetMessage,
) -> io::Result<NetMessage> {
    write_frame(stream, &request).await?;
    read_frame(stream).await
}

/// Download missing blocks from `peer` without mutating local state.
///
/// Opens a single TCP connection and reuses it for tip + all block fetches.
///
/// # Errors
/// Returns I/O errors.
pub async fn fetch_blocks_from_peer(
    peer: &str,
    local_tip: Option<u64>,
) -> io::Result<Vec<Block>> {
    let mut stream = TcpStream::connect(peer).await?;
    let tip_msg = exchange_on(&mut stream, NetMessage::GetTip).await?;
    let remote_tip = match tip_msg {
        NetMessage::Tip { height: Some(h) } => h,
        NetMessage::Tip { height: None } => return Ok(Vec::new()),
        NetMessage::Error { message } => return Err(io::Error::other(message)),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected tip response: {other:?}"),
            ));
        }
    };

    let start = match local_tip {
        None => 0,
        Some(h) => h.saturating_add(1),
    };
    if start > remote_tip {
        return Ok(Vec::new());
    }

    let mut blocks = Vec::with_capacity(
        usize::try_from(remote_tip.saturating_sub(start).saturating_add(1)).unwrap_or(0),
    );
    for height in start..=remote_tip {
        let resp = exchange_on(&mut stream, NetMessage::GetBlock { height }).await?;
        match resp {
            NetMessage::Block { block } => blocks.push(block),
            NetMessage::Error { message } => return Err(io::Error::other(message)),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected block response: {other:?}"),
                ));
            }
        }
    }
    Ok(blocks)
}

/// Apply previously fetched blocks under local validation.
///
/// # Errors
/// Returns ledger validation errors mapped to `io::Error`.
pub fn apply_fetched_blocks(
    store: &ChainStore,
    contract: &mut ElectionContract,
    verifier: &AnVerifier,
    codec: &ErasureCodec,
    blocks: &[Block],
) -> io::Result<u64> {
    let mut applied = 0u64;
    for block in blocks {
        store
            .append_block(block, contract, verifier, codec)
            .map_err(|e| io::Error::other(e.to_string()))?;
        applied += 1;
    }
    Ok(applied)
}

/// Sync missing blocks from `peer` into local store, applying to `contract`.
///
/// # Errors
/// Returns I/O or ledger validation errors mapped to `io::Error`.
pub async fn sync_from_peer(
    peer: &str,
    store: &ChainStore,
    contract: &mut ElectionContract,
    verifier: &AnVerifier,
    codec: &ErasureCodec,
) -> io::Result<u64> {
    let local_tip = store
        .tip_height()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let blocks = fetch_blocks_from_peer(peer, local_tip).await?;
    apply_fetched_blocks(store, contract, verifier, codec, &blocks)
}
