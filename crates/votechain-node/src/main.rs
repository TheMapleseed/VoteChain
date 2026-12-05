//! VoteChain node entrypoint (public or authorized).
//!
//! Copyright © The Mapleseed Inc. Author: David Harmon.

#![forbid(unsafe_code)]

mod config;
mod runtime;

use clap::{Parser, Subcommand, ValueEnum};
use config::{NodeConfig, NodeRole};
use runtime::NodeState;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use votechain_contract::AuthorizedMint;
use votechain_core::{
    Candidate, CandidateId, ContestId, ElectionId, ElectionPhase, StateId, Vid,
};
use votechain_crypto::{
    derive_nullifier, open_candidate, seal_candidate, token_id_from_nullifier, ElectionSealKey,
};
use votechain_ecc::{share_commitment, ErasureCodec};
use votechain_ledger::Tx;

#[derive(Debug, Parser)]
#[command(
    name = "votechain",
    about = "VoteChain node — public verifiers and authorized registrars",
    version
)]
struct Cli {
    /// Path to KDL node configuration.
    #[arg(short, long, default_value = "config/public-node.kdl")]
    config: PathBuf,

    /// Optional override for node role.
    #[arg(long, value_enum)]
    role: Option<RoleArg>,

    /// Run an in-memory foundation smoke demo (mint → cast → ECC).
    #[arg(long)]
    demo: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RoleArg {
    Public,
    Authorized,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PhaseArg {
    Register,
    Open,
    Closed,
    Tallied,
}

impl From<PhaseArg> for ElectionPhase {
    fn from(value: PhaseArg) -> Self {
        match value {
            PhaseArg::Register => Self::Register,
            PhaseArg::Open => Self::Open,
            PhaseArg::Closed => Self::Closed,
            PhaseArg::Tallied => Self::Tallied,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Listen, serve peers, and periodically sync.
    Run,
    /// Propose genesis block (SetPhase Register). Authorized only.
    ProposeGenesis,
    /// Advance election phase forward. Authorized only.
    SetPhase {
        /// Target phase (must be strictly later than current).
        #[arg(long, value_enum)]
        phase: PhaseArg,
    },
    /// Publish a candidate (UUIDv7 generated). Authorized only.
    AddCandidate {
        /// Display name.
        #[arg(long)]
        name: String,
        /// Contest id (e.g. US-House-TX-37).
        #[arg(long)]
        contest: String,
    },
    /// Public directory check for a voter id.
    Check {
        /// Public voter identifier.
        #[arg(long)]
        vid: String,
    },
    /// Authorized helper: mint a Vote NFT for vid (requires REGISTER phase).
    Mint {
        /// Public voter identifier.
        #[arg(long)]
        vid: String,
        /// Citizen secret material for nullifier derivation (demo only).
        #[arg(long, default_value = "demo-citizen-secret")]
        secret: String,
    },
    /// Authorized helper: seal a ballot on-device and cast (requires OPEN phase).
    Cast {
        /// Public voter identifier (looks up token on local contract).
        #[arg(long)]
        vid: String,
        /// Candidate UUIDv7.
        #[arg(long)]
        candidate: String,
        /// Optional 32-byte election seal key (hex). Generated if omitted.
        #[arg(long)]
        seal_key_hex: Option<String>,
    },
}

fn main() -> ExitCode {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    match rt.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("votechain: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut cfg = NodeConfig::load(&cli.config)?;
    if let Some(role) = cli.role {
        cfg.set_role(match role {
            RoleArg::Public => NodeRole::Public,
            RoleArg::Authorized => NodeRole::Authorized,
        });
    }

    print_banner(&cfg);

    if cli.demo {
        return run_demo(&cfg);
    }

    match cli.command {
        None => {
            println!(
                "Commands: run | propose-genesis | set-phase | add-candidate | check | mint | cast"
            );
            println!("Or pass --demo for an in-memory foundation walkthrough.");
            Ok(())
        }
        Some(Command::Run) => Arc::new(NodeState::open(cfg)?).run().await,
        Some(Command::ProposeGenesis) => cmd_propose_genesis(cfg).await,
        Some(Command::SetPhase { phase }) => cmd_set_phase(cfg, phase).await,
        Some(Command::AddCandidate { name, contest }) => {
            cmd_add_candidate(cfg, name, contest).await
        }
        Some(Command::Check { vid }) => NodeState::open(cfg)?.check_vid(&vid).await,
        Some(Command::Mint { vid, secret }) => cmd_mint(cfg, vid, secret).await,
        Some(Command::Cast {
            vid,
            candidate,
            seal_key_hex,
        }) => cmd_cast(cfg, vid, candidate, seal_key_hex).await,
    }
}

fn print_banner(cfg: &NodeConfig) {
    println!("VoteChain node");
    println!("  copyright : The Mapleseed Inc. — David Harmon");
    println!("  role      : {}", cfg.role());
    println!("  election  : {}", cfg.election());
    println!("  state     : {}", cfg.state());
    println!("  listen    : {}", cfg.listen());
    println!("  data_dir  : {}", cfg.data_dir().display());
    println!("  peers     : {}", cfg.peers().len());
}

async fn cmd_propose_genesis(cfg: NodeConfig) -> Result<(), Box<dyn std::error::Error>> {
    let height = NodeState::open(cfg)?.propose_genesis().await?;
    println!("proposed genesis at height {height}");
    Ok(())
}

async fn cmd_set_phase(
    cfg: NodeConfig,
    phase: PhaseArg,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = NodeState::open(cfg)?;
    let phase = ElectionPhase::from(phase);
    let height = state
        .propose_txs(vec![Tx::SetPhase {
            phase,
            attestation: format!("phase:{}", state.config().node_id()),
        }])
        .await?;
    println!("set phase to {phase:?} in block {height}");
    Ok(())
}

async fn cmd_add_candidate(
    cfg: NodeConfig,
    name: String,
    contest: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = NodeState::open(cfg)?;
    let cuid = CandidateId::generate();
    let candidate = Candidate::new(cuid, name, ContestId::new(contest)?)?;
    let height = state
        .propose_txs(vec![Tx::AddCandidate {
            candidate,
            attestation: format!("candidate:{}", state.config().node_id()),
        }])
        .await?;
    println!("added candidate {cuid} in block {height}");
    Ok(())
}

async fn cmd_mint(
    cfg: NodeConfig,
    vid: String,
    secret: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = NodeState::open(cfg)?;
    let election = ElectionId::new(state.config().election())?;
    let st = StateId::new(state.config().state())?;
    let nullifier = derive_nullifier(secret.as_bytes(), &election, &st);
    let token_id = token_id_from_nullifier(
        &nullifier,
        state.config().election(),
        state.config().state(),
    );
    let height = state
        .propose_txs(vec![Tx::MintVoteNft {
            vid: Vid::new(vid.clone())?,
            nullifier,
            attestation: format!("mint:{}", state.config().node_id()),
        }])
        .await?;
    println!(
        "minted {vid} in block {height}; token_id={}",
        hex::encode(token_id.as_bytes())
    );
    Ok(())
}

async fn cmd_cast(
    cfg: NodeConfig,
    vid: String,
    candidate: String,
    seal_key_hex: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = NodeState::open(cfg)?;
    let vid = Vid::new(vid)?;
    let candidate = CandidateId::parse(&candidate)?;
    let token_id = state
        .token_for_vid(&vid)
        .await?
        .ok_or("vid is not registered on local contract")?;
    let seal_key = load_or_generate_seal_key(seal_key_hex)?;
    let sealed = seal_candidate(&seal_key, candidate)?;
    println!("seal nonce={}", hex::encode(sealed.nonce));
    let height = state
        .propose_txs(vec![Tx::CastVote {
            token_id,
            ballot: sealed.ciphertext,
            candidate,
        }])
        .await?;
    println!("cast for {vid} → {candidate} in block {height}");
    Ok(())
}

fn load_or_generate_seal_key(
    seal_key_hex: Option<String>,
) -> Result<ElectionSealKey, Box<dyn std::error::Error>> {
    if let Some(hex_key) = seal_key_hex {
        let bytes = hex::decode(hex_key)?;
        if bytes.len() != 32 {
            return Err("seal_key_hex must be 32 bytes".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return Ok(ElectionSealKey::from_bytes(arr));
    }
    let key = ElectionSealKey::generate();
    println!(
        "generated seal key (store securely): {}",
        hex::encode(key.as_bytes())
    );
    Ok(key)
}

fn run_demo(cfg: &NodeConfig) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n--- foundation demo ---");
    let election = ElectionId::new(cfg.election())?;
    let state = StateId::new(cfg.state())?;
    let mut contract = votechain_contract::ElectionContract::deploy(election.clone(), state.clone());
    let auth = AuthorizedMint::new("demo-registrar-quorum")?;

    contract.set_phase(ElectionPhase::Register, &auth)?;
    let cuid = CandidateId::generate();
    contract.add_candidate(
        Candidate::new(
            cuid,
            "Ada Lovelace",
            ContestId::new("US-House-TX-37")?,
        )?,
        &auth,
    )?;

    if cfg.role() == NodeRole::Public {
        println!("Public node will not mint; simulating prior registrar mint locally for demo.");
    }

    let vid = Vid::new("TX-DEMO-1")?;
    let nullifier = derive_nullifier(b"demo-citizen-secret", &election, &state);
    let token = contract.mint_vote_nft(&auth, vid.clone(), nullifier)?;
    let check = contract.public_check(&vid);
    println!(
        "public_check({vid}): registered={}, voted={}",
        check.registered, check.voted
    );

    contract.set_phase(ElectionPhase::Open, &auth)?;
    let seal_key = ElectionSealKey::generate();
    let sealed = seal_candidate(&seal_key, cuid)?;
    let tracker = contract.cast_vote(&token, sealed.ciphertext.clone(), cuid)?;
    let opened = open_candidate(&seal_key, &sealed)?;
    assert_eq!(opened, cuid);
    println!("cast ok; paper tracker bound; sealed cuid opens to {opened}");

    let after = contract.public_check(&vid);
    println!(
        "public_check({vid}): registered={}, voted={}",
        after.registered, after.voted
    );

    contract.tally_open_one(&auth, cuid)?;
    println!("tally bucket for {cuid} incremented");

    let codec = ErasureCodec::state_small()?;
    let block = format!("demo-block:{vid}:{tracker:?}").into_bytes();
    let shares = codec.encode(&block)?;
    let commitment = share_commitment(&shares);
    let kept: Vec<_> = shares.into_iter().filter(|s| s.index >= 6).collect();
    let recovered = codec.decode_owned(kept)?;
    assert_eq!(recovered, block);
    println!(
        "ECC RS[{},{}]: commitment={:02x?} recovered_ok=true",
        codec.params().n,
        codec.params().k,
        &commitment[..8]
    );
    println!("--- demo complete ---");
    Ok(())
}
