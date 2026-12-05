//! Hybrid ML-KEM-768 + X25519 handshake.

use fips203::ml_kem_768::{self, CT_LEN, EK_LEN};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::TunnelError;
use crate::session::{SessionKeys, PqTunnel};

/// Wire protocol magic / version.
pub const TUNNEL_MAGIC: &[u8; 4] = b"VCQT";
/// Tunnel protocol version (hybrid PQ + classical).
pub const TUNNEL_VERSION: u8 = 1;

const X25519_LEN: usize = 32;
const HELLO_LEN: usize = 4 + 1 + EK_LEN + X25519_LEN;
const FINISH_LEN: usize = 4 + 1 + CT_LEN + X25519_LEN;

/// Which side of the handshake this endpoint plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelRole {
    /// Dialing peer (encapsulates to the listener's ML-KEM key).
    Initiator,
    /// Accepting peer (decapsulates).
    Responder,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct HybridSecret {
    mlkem: [u8; 32],
    x25519: [u8; 32],
}

fn derive_session_keys(secret: &HybridSecret, role: TunnelRole) -> Result<SessionKeys, TunnelError> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(&secret.mlkem);
    ikm[32..].copy_from_slice(&secret.x25519);
    let hk = Hkdf::<Sha256>::new(Some(b"votechain-tunnel-v1"), &ikm);
    ikm.zeroize();

    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    hk.expand(b"c2s", &mut c2s)
        .map_err(|_| TunnelError::KeyDerivation)?;
    hk.expand(b"s2c", &mut s2c)
        .map_err(|_| TunnelError::KeyDerivation)?;

    let keys = match role {
        TunnelRole::Initiator => SessionKeys {
            send: c2s,
            recv: s2c,
        },
        TunnelRole::Responder => SessionKeys {
            send: s2c,
            recv: c2s,
        },
    };
    Ok(keys)
}

fn read_header(buf: &[u8]) -> Result<(), TunnelError> {
    if buf.len() < 5 {
        return Err(TunnelError::Handshake("truncated header".into()));
    }
    if &buf[..4] != TUNNEL_MAGIC {
        return Err(TunnelError::Handshake("bad magic".into()));
    }
    if buf[4] != TUNNEL_VERSION {
        return Err(TunnelError::Handshake(format!(
            "unsupported version {}",
            buf[4]
        )));
    }
    Ok(())
}

/// Accept a TCP connection and complete the PQ hybrid handshake as responder.
///
/// # Errors
/// Returns handshake or I/O errors.
pub async fn accept_tunnel(mut stream: TcpStream) -> Result<PqTunnel, TunnelError> {
    let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(TunnelError::MlKem)?;
    let x_secret = StaticSecret::random_from_rng(OsRng);
    let x_public = PublicKey::from(&x_secret);

    let mut hello = Vec::with_capacity(HELLO_LEN);
    hello.extend_from_slice(TUNNEL_MAGIC);
    hello.push(TUNNEL_VERSION);
    hello.extend_from_slice(&ek.into_bytes());
    hello.extend_from_slice(x_public.as_bytes());
    stream.write_all(&hello).await?;
    stream.flush().await?;

    let mut finish = vec![0u8; FINISH_LEN];
    stream.read_exact(&mut finish).await?;
    read_header(&finish)?;

    let ct_bytes: [u8; CT_LEN] = finish[5..5 + CT_LEN]
        .try_into()
        .map_err(|_| TunnelError::Handshake("ml-kem ct length".into()))?;
    let peer_x: [u8; 32] = finish[5 + CT_LEN..5 + CT_LEN + X25519_LEN]
        .try_into()
        .map_err(|_| TunnelError::Handshake("x25519 length".into()))?;

    let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes).map_err(TunnelError::MlKem)?;
    let mlkem_ssk = dk.try_decaps(&ct).map_err(TunnelError::MlKem)?;
    let x_shared = x_secret.diffie_hellman(&PublicKey::from(peer_x));

    let secret = HybridSecret {
        mlkem: mlkem_ssk.into_bytes(),
        x25519: *x_shared.as_bytes(),
    };
    let keys = derive_session_keys(&secret, TunnelRole::Responder)?;
    Ok(PqTunnel::new(stream, keys))
}

/// Dial `addr`, complete the PQ hybrid handshake as initiator.
///
/// # Errors
/// Returns handshake or I/O errors.
pub async fn connect_tunnel(addr: &str) -> Result<PqTunnel, TunnelError> {
    let mut stream = TcpStream::connect(addr).await?;

    let mut hello = vec![0u8; HELLO_LEN];
    stream.read_exact(&mut hello).await?;
    read_header(&hello)?;

    let ek_bytes: [u8; EK_LEN] = hello[5..5 + EK_LEN]
        .try_into()
        .map_err(|_| TunnelError::Handshake("ml-kem ek length".into()))?;
    let peer_x: [u8; 32] = hello[5 + EK_LEN..5 + EK_LEN + X25519_LEN]
        .try_into()
        .map_err(|_| TunnelError::Handshake("x25519 length".into()))?;

    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes).map_err(TunnelError::MlKem)?;
    let (mlkem_ssk, ct) = ek.try_encaps().map_err(TunnelError::MlKem)?;

    let x_secret = StaticSecret::random_from_rng(OsRng);
    let x_public = PublicKey::from(&x_secret);
    let x_shared = x_secret.diffie_hellman(&PublicKey::from(peer_x));

    let mut finish = Vec::with_capacity(FINISH_LEN);
    finish.extend_from_slice(TUNNEL_MAGIC);
    finish.push(TUNNEL_VERSION);
    finish.extend_from_slice(&ct.into_bytes());
    finish.extend_from_slice(x_public.as_bytes());
    stream.write_all(&finish).await?;
    stream.flush().await?;

    let secret = HybridSecret {
        mlkem: mlkem_ssk.into_bytes(),
        x25519: *x_shared.as_bytes(),
    };
    let keys = derive_session_keys(&secret, TunnelRole::Initiator)?;
    Ok(PqTunnel::new(stream, keys))
}
