use crate::errors::{MySqlError, Result};
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

// Max payload length in a single MySQL packet frame is 2^24 - 1 (16MB - 1 byte = 0xFFFFFF)
const MAX_PACKET_SIZE: usize = 0xFF_FFFF;

// Every MySQL response is a packet which consists of a 4-byte header and a payload.
// Packet here is not a network packet. It is a MySQL protocol packet frame.
// First 3 bytes of the header is the length of the payload in bytes.
// 4th byte of the header is the sequence number.

// So we read 4 bytes to get the length and sequence number, and then we read the payload.

pub async fn read_packet(stream: &mut TcpStream) -> Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;

    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    let seq = header[3];

    if length > MAX_PACKET_SIZE {
        return Err(MySqlError::PacketTooLarge(length));
    }

    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await?;

    Ok((seq, payload.to_vec()))
}

pub async fn write_packet(stream: &mut TcpStream, seq: u8, payload: &[u8]) -> Result<()> {
    let len = payload.len();

    if len > MAX_PACKET_SIZE {
        return Err(MySqlError::PacketTooLarge(len));
    }

    let len_bytes = (len as u32).to_le_bytes();

    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&len_bytes[0..3]);
    buf.push(seq);
    buf.extend_from_slice(payload);

    stream.write_all(&buf).await?;

    Ok(())
}
