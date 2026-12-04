//! MySQL packet framing.
//!
//! Every MySQL message travels as one or more *frames*:
//!
//! ```text
//! Offset  Size  Field
//! 0       3     payload_length   u24 little-endian, 0 ..= 0xFFFFFF
//! 3       1     sequence_id      u8, +1 per frame (wraps 255 -> 0)
//! 4       N     payload
//! ```
//!
//! A frame can carry at most 0xFFFFFF bytes (16 MiB - 1). A longer message
//! is split into consecutive full frames of exactly 0xFFFFFF bytes followed
//! by one shorter frame; a frame of exactly 0xFFFFFF bytes therefore always
//! means "more follows". If the message length is an exact multiple of
//! 0xFFFFFF, the final frame is empty.
//!
//! [`read_packet`] and [`write_packet`] hide that splitting: callers always
//! deal in whole messages ("packets"). Both are generic over the stream so
//! they work on TCP, TLS or an in-memory pipe in tests.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::errors::{MySqlError, Result};

/// Largest payload a single frame can carry (2^24 - 1 bytes).
pub const MAX_FRAME_PAYLOAD: usize = 0xFF_FFFF;

/// Largest whole message we accept or send: 1 GiB, the ceiling of MySQL's
/// own `max_allowed_packet`. Guards against unbounded allocation if a
/// corrupt or hostile stream keeps announcing full frames.
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024 * 1024;

const HEADER_LEN: usize = 4;

/// Reads one whole MySQL message, reassembling it if it spans several frames.
///
/// Returns the sequence id of the **last** frame read (the next packet sent
/// in this exchange uses that value + 1) and the reassembled payload.
pub async fn read_packet<R>(stream: &mut R) -> Result<(u8, Vec<u8>)>
where
    R: AsyncRead + Unpin + ?Sized,
{
    read_packet_with_limit(stream, MAX_MESSAGE_SIZE).await
}

async fn read_packet_with_limit<R>(stream: &mut R, max_size: usize) -> Result<(u8, Vec<u8>)>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut payload = Vec::new();
    let mut expected_seq: Option<u8> = None;

    loop {
        let mut header = [0u8; HEADER_LEN];
        stream.read_exact(&mut header).await?;
        let frame_len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
        let seq = header[3];

        // Continuation frames must carry consecutive sequence ids. A gap
        // means frames were lost or two exchanges got interleaved; the bytes
        // that follow cannot be trusted.
        if let Some(expected) = expected_seq {
            if seq != expected {
                return Err(MySqlError::ProtocolViolation(format!(
                    "out-of-order packet frame: expected sequence id {expected}, got {seq}"
                )));
            }
        }

        let new_len = payload.len() + frame_len;
        if new_len > max_size {
            return Err(MySqlError::PacketTooLarge(new_len));
        }

        // Grow the buffer and read the frame straight into the new tail,
        // avoiding a temporary buffer and a second copy.
        let start = payload.len();
        payload.resize(new_len, 0);
        stream.read_exact(&mut payload[start..]).await?;

        if frame_len < MAX_FRAME_PAYLOAD {
            return Ok((seq, payload));
        }
        expected_seq = Some(seq.wrapping_add(1));
    }
}

/// Writes one whole MySQL message, splitting it into frames as needed.
///
/// `seq` is the sequence id of the first frame. Returns the sequence id the
/// next packet in this exchange must use.
pub async fn write_packet<W>(stream: &mut W, seq: u8, payload: &[u8]) -> Result<u8>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    if payload.len() > MAX_MESSAGE_SIZE {
        return Err(MySqlError::PacketTooLarge(payload.len()));
    }

    let mut seq = seq;
    let mut rest = payload;
    loop {
        let chunk_len = rest.len().min(MAX_FRAME_PAYLOAD);
        let (chunk, tail) = rest.split_at(chunk_len);

        let mut frame = Vec::with_capacity(HEADER_LEN + chunk_len);
        frame.extend_from_slice(&(chunk_len as u32).to_le_bytes()[..3]);
        frame.push(seq);
        frame.extend_from_slice(chunk);
        stream.write_all(&frame).await?;

        seq = seq.wrapping_add(1);
        rest = tail;
        // A full frame always promises another; stopping only after a short
        // (possibly empty) frame also covers exact multiples of 0xFFFFFF and
        // the empty payload.
        if chunk_len < MAX_FRAME_PAYLOAD {
            break;
        }
    }

    // Buffered transports (TLS, BufWriter) hold bytes until flushed.
    stream.flush().await?;
    Ok(seq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Writes `payload` through one end of an in-memory pipe and reads it
    /// back from the other, concurrently so a full pipe cannot deadlock.
    async fn round_trip(payload: &[u8], first_seq: u8) -> (u8, u8, Vec<u8>) {
        let (mut client, mut server) = duplex(64 * 1024);
        let (written, read) = tokio::join!(write_packet(&mut client, first_seq, payload), async {
            read_packet(&mut server).await
        });
        let next_seq = written.unwrap();
        let (last_seq, data) = read.unwrap();
        (next_seq, last_seq, data)
    }

    /// Splits raw wire bytes into (frame_len, seq) headers.
    fn frame_headers(mut wire: &[u8]) -> Vec<(usize, u8)> {
        let mut out = Vec::new();
        while !wire.is_empty() {
            let len = u32::from_le_bytes([wire[0], wire[1], wire[2], 0]) as usize;
            out.push((len, wire[3]));
            wire = &wire[HEADER_LEN + len..];
        }
        out
    }

    async fn wire_bytes(payload: &[u8], seq: u8) -> Vec<u8> {
        let mut wire = Vec::new();
        write_packet(&mut wire, seq, payload).await.unwrap();
        wire
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test]
    async fn round_trips_every_boundary_size() {
        for len in [
            0,
            1,
            MAX_FRAME_PAYLOAD - 1,
            MAX_FRAME_PAYLOAD,
            MAX_FRAME_PAYLOAD + 1,
            2 * MAX_FRAME_PAYLOAD,
            2 * MAX_FRAME_PAYLOAD + 5,
        ] {
            let payload = pattern(len);
            let frames = len / MAX_FRAME_PAYLOAD + 1;
            let (next_seq, last_seq, data) = round_trip(&payload, 3).await;
            assert_eq!(data.len(), len, "length for {len}");
            assert!(data == payload, "content for {len}");
            assert_eq!(last_seq, 3 + frames as u8 - 1, "last seq for {len}");
            assert_eq!(next_seq, 3 + frames as u8, "next seq for {len}");
        }
    }

    #[tokio::test]
    async fn exact_multiple_of_frame_size_ends_with_empty_frame() {
        let wire = wire_bytes(&pattern(MAX_FRAME_PAYLOAD), 0).await;
        assert_eq!(frame_headers(&wire), vec![(MAX_FRAME_PAYLOAD, 0), (0, 1)]);

        let wire = wire_bytes(&pattern(2 * MAX_FRAME_PAYLOAD), 7).await;
        assert_eq!(
            frame_headers(&wire),
            vec![(MAX_FRAME_PAYLOAD, 7), (MAX_FRAME_PAYLOAD, 8), (0, 9)]
        );
    }

    #[tokio::test]
    async fn small_and_empty_payloads_use_one_frame() {
        assert_eq!(frame_headers(&wire_bytes(b"abc", 5).await), vec![(3, 5)]);
        assert_eq!(frame_headers(&wire_bytes(b"", 0).await), vec![(0, 0)]);
    }

    #[tokio::test]
    async fn sequence_id_wraps_from_255_to_0() {
        let payload = pattern(MAX_FRAME_PAYLOAD + 10);
        let wire = wire_bytes(&payload, 255).await;
        assert_eq!(
            frame_headers(&wire),
            vec![(MAX_FRAME_PAYLOAD, 255), (10, 0)]
        );
        let (last_seq, data) = read_packet(&mut wire.as_slice()).await.unwrap();
        assert_eq!(last_seq, 0);
        assert!(data == payload);
    }

    #[tokio::test]
    async fn out_of_order_continuation_frame_is_rejected() {
        let mut wire = wire_bytes(&pattern(MAX_FRAME_PAYLOAD + 10), 0).await;
        // Corrupt the second frame's sequence id (expected 1).
        wire[HEADER_LEN + MAX_FRAME_PAYLOAD + 3] = 5;
        let err = read_packet(&mut wire.as_slice()).await.unwrap_err();
        assert!(
            matches!(&err, MySqlError::ProtocolViolation(m) if m.contains("expected sequence id 1, got 5")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn message_over_the_size_limit_is_rejected() {
        let wire = wire_bytes(&pattern(MAX_FRAME_PAYLOAD + 10), 0).await;
        let err = read_packet_with_limit(&mut wire.as_slice(), MAX_FRAME_PAYLOAD)
            .await
            .unwrap_err();
        assert!(
            matches!(err, MySqlError::PacketTooLarge(n) if n == MAX_FRAME_PAYLOAD + 10),
            "{err}"
        );
    }

    #[tokio::test]
    async fn truncated_stream_is_an_io_error() {
        let wire = wire_bytes(b"hello world", 0).await;
        let err = read_packet(&mut &wire[..wire.len() - 3]).await.unwrap_err();
        assert!(
            matches!(&err, MySqlError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "{err}"
        );
        // A full frame announcing a continuation that never arrives.
        let wire = wire_bytes(&pattern(MAX_FRAME_PAYLOAD), 0).await;
        let err = read_packet(&mut &wire[..HEADER_LEN + MAX_FRAME_PAYLOAD])
            .await
            .unwrap_err();
        assert!(matches!(err, MySqlError::Io(_)), "{err}");
    }
}
