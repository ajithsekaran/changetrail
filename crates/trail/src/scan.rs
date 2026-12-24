//! Walks the frames of a segment file without holding record bodies in
//! memory.
//!
//! Recovery has to check every frame of the newest segment (up to 128 MiB,
//! and a single frame can be 1 GiB). The scanner reads each frame's 16-byte
//! header, then streams its body through the CRC in 64 KiB chunks, so memory
//! use stays constant however large the records are.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use crate::crc::{crc32c, crc32c_append};
use crate::error::{Result, TrailError};
use crate::frame::{FrameHeader, FRAME_CRC_LEN, FRAME_HEADER_LEN};

const CHUNK: usize = 64 * 1024;

/// A frame whose checksum matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScannedFrame {
    /// Byte offset of the frame in the segment.
    pub offset: u64,
    pub header: FrameHeader,
}

impl ScannedFrame {
    /// Offset just past this frame.
    pub fn end(&self) -> u64 {
        self.offset + self.header.frame_len() as u64
    }
}

/// One step of a scan.
#[derive(Debug)]
pub enum ScanStep {
    Frame(ScannedFrame),
    /// The file ends exactly at a frame boundary.
    End,
    /// The file ends partway through the frame starting at `offset`.
    Incomplete {
        offset: u64,
    },
    /// The frame at `offset` is damaged (impossible length or CRC
    /// mismatch). Nothing after it can be trusted, because its length can't.
    Corrupt {
        offset: u64,
        error: TrailError,
    },
}

/// Sequential frame scanner over one segment file.
pub struct FrameScanner<'f> {
    file: &'f mut File,
    file_len: u64,
    pos: u64,
    buf: Box<[u8]>,
}

impl<'f> FrameScanner<'f> {
    /// Scans `file` from byte `start` (normally just past the segment
    /// header) to its current end.
    pub fn new(file: &'f mut File, start: u64) -> Result<Self> {
        let file_len = file.metadata().map_err(storage)?.len();
        file.seek(SeekFrom::Start(start)).map_err(storage)?;
        Ok(Self {
            file,
            file_len,
            pos: start,
            buf: vec![0u8; CHUNK].into_boxed_slice(),
        })
    }

    /// The next frame, or why the scan stopped. After anything but
    /// `ScanStep::Frame` the scan is over.
    ///
    /// Returns `Err` only for I/O errors and for intact frames this build
    /// can't read (`Incompatible`), which no caller may repair.
    pub fn next_step(&mut self) -> Result<ScanStep> {
        let offset = self.pos;
        let remaining = self.file_len - offset;
        if remaining == 0 {
            return Ok(ScanStep::End);
        }
        if remaining < FRAME_HEADER_LEN as u64 {
            return Ok(ScanStep::Incomplete { offset });
        }
        let mut head = [0u8; FRAME_HEADER_LEN];
        self.file.read_exact(&mut head).map_err(storage)?;
        let header = match FrameHeader::parse(&head) {
            Ok(h) => h,
            Err(error) => return Ok(ScanStep::Corrupt { offset, error }),
        };
        if remaining < header.frame_len() as u64 {
            return Ok(ScanStep::Incomplete { offset });
        }

        let mut crc = crc32c(&head);
        let mut left = header.body_len;
        while left > 0 {
            let n = left.min(CHUNK);
            self.file.read_exact(&mut self.buf[..n]).map_err(storage)?;
            crc = crc32c_append(crc, &self.buf[..n]);
            left -= n;
        }
        let mut stored = [0u8; FRAME_CRC_LEN];
        self.file.read_exact(&mut stored).map_err(storage)?;
        let stored = u32::from_le_bytes(stored);
        if stored != crc {
            return Ok(ScanStep::Corrupt {
                offset,
                error: TrailError::Corrupt(format!(
                    "frame CRC32C mismatch: stored 0x{stored:08X}, computed 0x{crc:08X}"
                )),
            });
        }
        header.check_known()?;
        self.pos += header.frame_len() as u64;
        Ok(ScanStep::Frame(ScannedFrame { offset, header }))
    }
}

fn storage(e: io::Error) -> TrailError {
    TrailError::Storage(format!("reading segment: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{encode, FLAG_END_OF_UNIT};
    use std::fs;
    use std::path::PathBuf;

    fn file_with(name: &str, bytes: &[u8]) -> (PathBuf, File) {
        let path = std::env::temp_dir().join(format!("scan_{name}_{}", std::process::id()));
        fs::write(&path, bytes).unwrap();
        let file = File::open(&path).unwrap();
        (path, file)
    }

    fn frames() -> Vec<u8> {
        let mut out = b"HDR".to_vec(); // stands in for a segment header
        encode(&mut out, 1, 0, 1, b"begin").unwrap();
        encode(&mut out, 2, 0, 2, &vec![0x5A; 200_000]).unwrap(); // several chunks
        encode(&mut out, 3, FLAG_END_OF_UNIT, 3, b"commit").unwrap();
        out
    }

    fn scan_all(file: &mut File) -> (Vec<ScannedFrame>, ScanStep) {
        let mut scanner = FrameScanner::new(file, 3).unwrap();
        let mut seen = Vec::new();
        loop {
            match scanner.next_step().unwrap() {
                ScanStep::Frame(f) => seen.push(f),
                stop => return (seen, stop),
            }
        }
    }

    #[test]
    fn walks_every_frame_including_large_bodies() {
        let bytes = frames();
        let (path, mut file) = file_with("walk", &bytes);
        let (seen, stop) = scan_all(&mut file);
        assert!(matches!(stop, ScanStep::End));
        assert_eq!(
            seen.iter().map(|f| f.header.lsn).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(seen[0].offset, 3);
        assert_eq!(seen[1].header.body_len, 200_000);
        assert!(seen[2].header.ends_unit());
        assert_eq!(seen[2].end(), bytes.len() as u64);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_cut_frame_is_incomplete_at_its_start() {
        let bytes = frames();
        let (path, mut file) = file_with("cut", &bytes[..bytes.len() - 1]);
        let (seen, stop) = scan_all(&mut file);
        assert_eq!(seen.len(), 2);
        assert!(matches!(stop, ScanStep::Incomplete { offset } if offset == seen[1].end()));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_damaged_body_is_corrupt_at_its_frame() {
        let mut bytes = frames();
        bytes[3 + 25 + 100_000] ^= 0x01; // inside the large body
        let (path, mut file) = file_with("damaged", &bytes);
        let (seen, stop) = scan_all(&mut file);
        assert_eq!(seen.len(), 1);
        assert!(matches!(stop, ScanStep::Corrupt { offset, .. } if offset == seen[0].end()));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn zeros_after_the_last_frame_are_corrupt_not_end() {
        // What some file systems leave behind after a crash: the file grew,
        // but the data never reached the disk.
        let mut bytes = frames();
        let end = bytes.len() as u64;
        bytes.extend_from_slice(&[0u8; 40]);
        let (path, mut file) = file_with("zeros", &bytes);
        let (seen, stop) = scan_all(&mut file);
        assert_eq!(seen.len(), 3);
        assert!(matches!(stop, ScanStep::Corrupt { offset, .. } if offset == end));
        fs::remove_file(path).unwrap();
    }
}
