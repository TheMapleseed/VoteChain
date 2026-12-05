//! Application-message codec over a sealed PQ tunnel.

use std::io;

use votechain_tunnel::PqTunnel;

use crate::message::NetMessage;

/// Maximum plaintext application frame (16 MiB).
const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Serialize and seal one [`NetMessage`] into the tunnel.
///
/// # Errors
/// Returns I/O or codec errors.
pub async fn write_frame(tunnel: &mut PqTunnel, msg: &NetMessage) -> io::Result<()> {
    let bytes =
        bincode::serialize(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    tunnel
        .write_sealed(&bytes)
        .await
        .map_err(|e| io::Error::other(e.to_string()))
}

/// Open and deserialize one [`NetMessage`] from the tunnel.
///
/// # Errors
/// Returns I/O or codec errors.
pub async fn read_frame(tunnel: &mut PqTunnel) -> io::Result<NetMessage> {
    let buf = tunnel
        .read_sealed()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    if buf.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    bincode::deserialize(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
