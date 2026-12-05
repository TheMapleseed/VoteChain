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
    derive_nullifier, open_candidate, seal_candidate, ElectionSealKey,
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

#[derive(Debug, Subcommand)]
enum Command {
    /// Listen, serve peers, and periodically sync.
    Run,
    /// Propose genesis block (SetPhase Register). Authorized only.
    ProposeGenesis,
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
        cfg.role = match role {
            RoleArg::Public => NodeRole::Public,
            RoleArg::Authorized => NodeRole::Authorized,
        };
    }

    println!("VoteChain node");
    println!("  copyright : The Mapleseed Inc. — David Harmon");
    println!("  role      : {}", cfg.role);
    println!("  election  : {}", cfg.election);
    println!("  state     : {}", cfg.state);
    println!("  listen    : {}", cfg.listen);
    println!("  data_dir  : {}", cfg.data_dir.display());
    println!("  peers     : {}", cfg.peers.len());

    if cli.demo {
        return run_demo(&cfg);
    }

    match cli.command {
        None => {
            println!("Commands: run | propose-genesis | check --vid ID | mint --vid ID");
            println!("Or pass --demo for an in-memory foundation walkthrough.");
            Ok(())
        }
        Some(Command::Run) => {
            let state = Arc::new(NodeState::open(cfg)?);
            state.run().await
        }
        Some(Command::ProposeGenesis) => {
            let state = NodeState::open(cfg)?;
            let height = state.propose_genesis().await?;
            println!("proposed genesis at height {height}");
            Ok(())
        }
        Some(Command::Check { vid }) => {
            let state = NodeState::open(cfg)?;
            state.check_vid(&vid).await
        }
        Some(Command::Mint { vid, secret }) => {
            let state = NodeState::open(cfg)?;
            let election = ElectionId::new(&state.cfg.election)?;
            let st = StateId::new(&state.cfg.state)?;
            let nullifier = derive_nullifier(secret.as_bytes(), &election, &st);
            let height = state
                .propose_txs(vec![Tx::MintVoteNft {
                    vid: Vid::new(vid.clone())?,
                    nullifier,
                    attestation: format!("mint:{}", state.cfg.node_id),
                }])
                .await?;
            println!("minted {vid} in block {height}");
            Ok(())
        }
    }
}

fn run_demo(cfg: &NodeConfig) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n--- foundation demo ---");
    let election = ElectionId::new(&cfg.election)?;
    let state = StateId::new(&cfg.state)?;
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

    if cfg.role == NodeRole::Public {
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
    let recovered = codec.decode(&kept)?;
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
