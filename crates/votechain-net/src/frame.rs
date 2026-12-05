//! Length-prefixed frame codec over Tokio TCP streams.

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::message::NetMessage;

/// Maximum frame size (16 MiB).
const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Write one message as `u32_be length || bincode bytes`.
///
/// # Errors
/// Returns I/O or codec errors.
pub async fn write_frame(stream: &mut TcpStream, msg: &NetMessage) -> io::Result<()> {
    let bytes = bincode::serialize(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "frame length overflow")
    })?;
    stream.write_u32(len).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Read one length-prefixed message.
///
/// # Errors
/// Returns I/O or codec errors.
pub async fn read_frame(stream: &mut TcpStream) -> io::Result<NetMessage> {
    let len = stream.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    bincode::deserialize(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
