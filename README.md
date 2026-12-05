# VoteChain

**Copyright © The Mapleseed Inc.**  
**Author: David Harmon**

VoteChain is a design for running elections on a blockchain in a way regular people can understand and check.

This repository holds the technical proposal (`votechain-proposal.tex` / `.pdf`) and a working Rust node stack (Authorized / Public roles, ledger, ECC, TCP sync). The short version is below.

---

## What problem does this solve?

In an election you need to know three simple things:

1. **Is this person allowed to vote?** (Are they a legally verified citizen on the voter register?)
2. **Did they vote only once** in this election for their state?
3. **Can anyone check the results** without trusting a black box?

VoteChain is built so the answers are yes, yes, and yes.

---

## The big idea in one sentence

**A vote is a special digital token (like an NFT) that can only exist after an official registrar confirms you are legally registered — and anyone can look up whether you registered and whether you voted, while your actual choice stays private on the network.**

---

## How it works (plain English)

### 1. Two kinds of computers (nodes)

| Who | What they do |
|-----|----------------|
| **Authorized Nodes** | Run by **official election registrars**. Only they can say “this person is on the legal register” and create a voting token. They also finalize the official record. |
| **Public Nodes** | **Anyone** can download the software, build it, and run one. These nodes copy the public record, double-check it, and answer questions like “is this person registered?” They **cannot** create fake voters. |

So: **officials control who gets a ballot; the public can watch and verify.**

### 2. Your vote is a Vote NFT

- When a registrar verifies you, the system creates a **soulbound** vote token (it cannot be sold or given away).
- No verification → **no token** → **no vote**.
- You can cast that token **once**. After you vote, it is marked as cast.

### 3. Anyone can check registration and turnout

Using a public voter id, anyone can ask:

- Was this person **registered**?  
- Did they **vote**? (yes/no)

They **cannot** see **whom** you voted for from the public network record.

### 4. Voting on your device + a paper receipt

- On your device (or precinct machine), your choice is **encrypted before it leaves the device**.
- You get a **paper receipt** that shows **whom you voted for**, plus a code that ties that paper to the digital record.
- That way you can confirm: “Yes, that’s who I meant,” while the open network still doesn’t broadcast your choice.

### 5. Candidates have clear digital IDs

Every candidate/option gets a **UUIDv7** id stored in an on-chain election “smart contract” (a program and data living on the ledger).

- Your encrypted ballot points at that id.
- The tally counts votes **per candidate id**.
- You can check that your vote was counted for the **correct** candidate, not mixed up with someone else.

### 6. The rules live on the blockchain

Election settings, the candidate list, “who registered / who voted,” and the counting logic are stored **on the chain itself**, like a smart contract — so Public Nodes can re-run the same checks.

### 7. The chain protects its own data

Blocks are stored with **error-correcting codes** (extra pieces of data). If some computers fail or lose pieces, honest nodes can still rebuild and check that the chain is valid.

### 8. Peer links are encrypted with post-quantum crypto

Every node-to-node connection opens a **hybrid tunnel** first (ML-KEM-768 + X25519), then seals application messages with XChaCha20-Poly1305. Gossip and sync never travel as cleartext on the wire.

---

## What is public vs private?

| Public | Private |
|--------|---------|
| Whether someone is registered | Whom they voted for (on the network) |
| Whether someone voted | Your device keys and raw ID documents |
| Candidate names and ids | — |
| Final totals per candidate | — |
| Paper receipt (to the voter who holds it) | Strangers reading that receipt |

---

## What’s in this repo right now?

| Path | What it is |
|------|------------|
| `votechain-proposal.tex` / `.pdf` | Full technical proposal |
| `crates/` | Rust foundation (edition 2024) |
| `config/*.kdl` | Sample Public / Authorized node configs |
| `.gitignore` | Ignores LaTeX and Rust build junk |

### Rust crates

| Crate | Role |
|-------|------|
| `votechain-core` | Vote NFT, UUIDv7 candidates, phases, ids |
| `votechain-crypto` | Nullifiers, on-device ballot sealing |
| `votechain-contract` | Mint / cast / revoke / public_check state machine |
| `votechain-ecc` | Reed–Solomon block share encode/decode |
| `votechain-ledger` | Blocks, AN signatures, redb chain store |
| `votechain-tunnel` | Post-quantum hybrid tunnel (ML-KEM-768 + X25519 → XChaCha20-Poly1305) |
| `votechain-net` | Application gossip / sync over the PQ tunnel |
| `votechain-node` | `votechain` binary (public or authorized) |

### Build and try

```bash
cargo test --workspace

# In-memory smoke demo
cargo run -p votechain-node -- --config config/authorized-node.kdl --demo

# Authorized node: genesis → candidates → mint → open → listen
cargo run -p votechain-node -- --config config/authorized-node.kdl propose-genesis
# Copy data/authorized/an.pubkey into config/public-node.kdl trusted_ans
cargo run -p votechain-node -- --config config/authorized-node.kdl \
  add-candidate --name "Ada Lovelace" --contest US-House-TX-37
cargo run -p votechain-node -- --config config/authorized-node.kdl mint --vid TX-10001
cargo run -p votechain-node -- --config config/authorized-node.kdl set-phase --phase open
# Use the UUIDv7 printed by add-candidate:
cargo run -p votechain-node -- --config config/authorized-node.kdl \
  cast --vid TX-10001 --candidate <cuid>
cargo run -p votechain-node -- --config config/authorized-node.kdl run

# Public node (other terminal): sync + check
cargo run -p votechain-node -- --config config/public-node.kdl run
cargo run -p votechain-node -- --config config/public-node.kdl check --vid TX-10001
```

To rebuild the PDF (needs a LaTeX install):

```bash
pdflatex votechain-proposal.tex
pdflatex votechain-proposal.tex
```

---

## What this is not (yet)

- Not a finished product you can run a real election on tomorrow.
- Not full HotStuff/Tendermint yet (v1 uses authorized-node signed block finality + PQ-tunneled TCP sync).
- Tunnel is hybrid PQ+classical for session secrecy; AN block signatures are still ed25519 in v1 (ML-DSA planned).
- Not a replacement for vital records or citizenship law — registrars still decide who is legally eligible; the chain records and enforces that decision.
- Not a crypto trading NFT — vote tokens cannot be transferred or sold.

---

## Remote

https://github.com/TheMapleseed/VoteChain
