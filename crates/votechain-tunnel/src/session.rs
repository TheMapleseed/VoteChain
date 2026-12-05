//! Sealed record layer over an established hybrid session.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::TunnelError;

/// Maximum plaintext per sealed record (16 MiB).
const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
const NONCE_LEN: usize = 24;

/// Directional session keys (zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub(crate) send: [u8; 32],
    pub(crate) recv: [u8; 32],
}

/// Established post-quantum tunnel wrapping a TCP stream.
pub struct PqTunnel {
    stream: TcpStream,
    send: XChaCha20Poly1305,
    recv: XChaCha20Poly1305,
    /// Keys retained only so ZeroizeOnDrop runs if cipher drop order changes.
    _keys: SessionKeys,
}

impl PqTunnel {
    pub(crate) fn new(stream: TcpStream, keys: SessionKeys) -> Self {
        let send = XChaCha20Poly1305::new(Key::from_slice(&keys.send));
        let recv = XChaCha20Poly1305::new(Key::from_slice(&keys.recv));
        Self {
            stream,
            send,
            recv,
            _keys: keys,
        }
    }

    /// Seal and write one plaintext record: `u32_be len || nonce24 || ciphertext`.
    ///
    /// # Errors
    /// Returns encrypt or I/O errors.
    pub async fn write_sealed(&mut self, plaintext: &[u8]) -> Result<(), TunnelError> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(TunnelError::RecordTooLarge);
        }
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = self
            .send
            .encrypt(XNonce::from_slice(&nonce), plaintext)
            .map_err(|_| TunnelError::Encrypt)?;
        let frame_len = NONCE_LEN
            .checked_add(ciphertext.len())
            .ok_or(TunnelError::RecordTooLarge)?;
        let len = u32::try_from(frame_len)
            .map_err(|_| TunnelError::RecordTooLarge)?;
        self.stream.write_u32(len).await?;
        self.stream.write_all(&nonce).await?;
        self.stream.write_all(&ciphertext).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Read and open one sealed record.
    ///
    /// # Errors
    /// Returns decrypt or I/O errors.
    pub async fn read_sealed(&mut self) -> Result<Vec<u8>, TunnelError> {
        let len = self.stream.read_u32().await? as usize;
        if len < NONCE_LEN || len > MAX_PLAINTEXT.saturating_add(NONCE_LEN).saturating_add(16) {
            return Err(TunnelError::RecordTooLarge);
        }
        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).await?;
        let (nonce, ciphertext) = buf.split_at(NONCE_LEN);
        self.recv
            .decrypt(XNonce::from_slice(nonce), ciphertext)
            .map_err(|_| TunnelError::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use crate::handshake::{accept_tunnel, connect_tunnel};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hybrid_tunnel_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tunnel = accept_tunnel(stream).await.unwrap();
            let msg = tunnel.read_sealed().await.unwrap();
            assert_eq!(msg, b"votechain-pq");
            tunnel.write_sealed(b"ack").await.unwrap();
        });

        let mut client = connect_tunnel(&addr.to_string()).await.unwrap();
        client.write_sealed(b"votechain-pq").await.unwrap();
        let reply = client.read_sealed().await.unwrap();
        assert_eq!(reply, b"ack");
        server.await.unwrap();
    }
}
