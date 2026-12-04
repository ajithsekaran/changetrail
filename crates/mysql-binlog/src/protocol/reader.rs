//! A bounds-checked cursor over a byte slice.
//!
//! Binlog events come from the network, so every length inside them is
//! untrusted. Indexing a slice directly (`payload[pos + 3]`) panics on a short
//! or malformed event and takes the whole process down. Every read here
//! checks the remaining length first and returns a `ProtocolViolation` naming
//! what was being read, so a bad event becomes a clear error instead.

use crate::errors::{MySqlError, Result};

#[derive(Debug, Clone)]
pub struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    /// Reads `buf` from the start. Pass an already-limited slice (e.g. with the
    /// CRC32 tail removed) so reads cannot run into bytes that are not data.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Takes the next `n` bytes.
    pub fn bytes(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(MySqlError::ProtocolViolation(format!(
                "truncated {what}: need {n} bytes, {} left",
                self.remaining()
            )));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub fn skip(&mut self, n: usize, what: &str) -> Result<()> {
        self.bytes(n, what).map(|_| ())
    }

    /// Takes everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    pub fn u8(&mut self, what: &str) -> Result<u8> {
        Ok(self.bytes(1, what)?[0])
    }

    /// Unsigned little-endian integer of `n` (1..=8) bytes.
    pub fn uint_le(&mut self, n: usize, what: &str) -> Result<u64> {
        debug_assert!((1..=8).contains(&n));
        let b = self.bytes(n, what)?;
        Ok(b.iter()
            .rev()
            .fold(0u64, |acc, &byte| (acc << 8) | byte as u64))
    }

    /// Unsigned big-endian integer of `n` (1..=8) bytes.
    pub fn uint_be(&mut self, n: usize, what: &str) -> Result<u64> {
        debug_assert!((1..=8).contains(&n));
        let b = self.bytes(n, what)?;
        Ok(b.iter().fold(0u64, |acc, &byte| (acc << 8) | byte as u64))
    }

    pub fn u16_le(&mut self, what: &str) -> Result<u16> {
        Ok(self.uint_le(2, what)? as u16)
    }

    pub fn u32_le(&mut self, what: &str) -> Result<u32> {
        Ok(self.uint_le(4, what)? as u32)
    }

    pub fn u64_le(&mut self, what: &str) -> Result<u64> {
        self.uint_le(8, what)
    }

    /// MySQL length-encoded ("packed") integer. `0xFB` (SQL NULL marker) is
    /// rejected: no place that calls this can legitimately contain NULL.
    pub fn lenenc_int(&mut self, what: &str) -> Result<u64> {
        match self.u8(what)? {
            n @ 0..=250 => Ok(n as u64),
            252 => self.uint_le(2, what),
            253 => self.uint_le(3, what),
            254 => self.uint_le(8, what),
            other => Err(MySqlError::ProtocolViolation(format!(
                "invalid length-encoded integer prefix 0x{other:02X} in {what}"
            ))),
        }
    }

    /// Length-encoded integer that must fit in memory as a byte count.
    pub fn lenenc_len(&mut self, what: &str) -> Result<usize> {
        let n = self.lenenc_int(what)?;
        let n = usize::try_from(n).map_err(|_| {
            MySqlError::ProtocolViolation(format!("length {n} in {what} is too large"))
        })?;
        if n > self.remaining() {
            return Err(MySqlError::ProtocolViolation(format!(
                "length {n} in {what} exceeds the {} bytes left",
                self.remaining()
            )));
        }
        Ok(n)
    }

    /// Length-encoded byte string.
    pub fn lenenc_bytes(&mut self, what: &str) -> Result<&'a [u8]> {
        let n = self.lenenc_len(what)?;
        self.bytes(n, what)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_integers_both_endians() {
        let mut r = ByteReader::new(&[0x01, 0x02, 0x03, 0x01, 0x02, 0x03]);
        assert_eq!(r.uint_le(3, "x").unwrap(), 0x030201);
        assert_eq!(r.uint_be(3, "x").unwrap(), 0x010203);
        assert!(r.is_empty());
    }

    #[test]
    fn truncation_is_an_error_not_a_panic() {
        let mut r = ByteReader::new(&[0x01]);
        let err = r.u32_le("thing").unwrap_err().to_string();
        assert!(err.contains("truncated thing"), "{err}");
    }

    #[test]
    fn lenenc() {
        let mut r = ByteReader::new(&[0x05, 0xFC, 0x00, 0x01, 0xFD, 0x01, 0x00, 0x01]);
        assert_eq!(r.lenenc_int("a").unwrap(), 5);
        assert_eq!(r.lenenc_int("b").unwrap(), 256);
        assert_eq!(r.lenenc_int("c").unwrap(), 0x010001);
        assert!(ByteReader::new(&[0xFB]).lenenc_int("d").is_err());
    }

    #[test]
    fn lenenc_len_rejects_lengths_past_the_end() {
        let mut r = ByteReader::new(&[0x09, b'a']);
        assert!(r.lenenc_bytes("s").is_err());
    }
}
