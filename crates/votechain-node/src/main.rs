//! VoteChain node entrypoint (public or authorized).
//!
//! Copyright © The Mapleseed Inc. Author: David Harmon.

#![forbid(unsafe_code)]

mod config;

use clap::{Parser, ValueEnum};
use config::{NodeConfig, NodeRole};
use std::path::PathBuf;
use std::process::ExitCode;
use votechain_contract::{AuthorizedMint, ElectionContract};
use votechain_core::{
    Candidate, CandidateId, ContestId, ElectionId, ElectionPhase, StateId, Vid,
};
use votechain_crypto::{
    derive_nullifier, open_candidate, seal_candidate, ElectionSealKey,
};
use votechain_ecc::{share_commitment, ErasureCodec};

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
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RoleArg {
    Public,
    Authorized,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("votechain: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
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
    println!("  peers     : {}", cfg.peers.len());

    match cfg.role {
        NodeRole::Public => {
            println!(
                "  mode      : public verifier (no mint keys; sync/verify only)"
            );
        }
        NodeRole::Authorized => {
            println!(
                "  mode      : authorized registrar (mint/revoke + BFT duties)"
            );
        }
    }

    if cli.demo {
        run_demo(&cfg)?;
    } else {
        println!("Ready. Pass --demo for an in-memory foundation walkthrough.");
        println!("Networking / BFT consensus wiring comes next.");
    }

    Ok(())
}

fn run_demo(cfg: &NodeConfig) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n--- foundation demo ---");
    let election = ElectionId::new(&cfg.election)?;
    let state = StateId::new(&cfg.state)?;
    let mut contract = ElectionContract::deploy(election.clone(), state.clone());
    let auth = AuthorizedMint::new("demo-registrar-quorum");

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
    // Drop 6 shares (within RS[16,10] erasure tolerance).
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
