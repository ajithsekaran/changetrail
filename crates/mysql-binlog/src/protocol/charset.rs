//! Decoding character data according to a MySQL collation ID.
//!
//! In a row event a `VARCHAR`/`CHAR`/`TEXT` value is just bytes in the
//! column's character set. The old decoder ran every value through
//! `String::from_utf8_lossy`. That replaces any byte that isn't valid UTF-8
//! with `U+FFFD`, so `latin1` text and `BINARY`/`VARBINARY` data were silently
//! corrupted.
//!
//! Now the collation ID from TABLE_MAP optional metadata decides:
//! - `binary` (63) → bytes, untouched.
//! - `utf8mb4` / `utf8mb3` / `ascii` → strict UTF-8 (invalid bytes are an error,
//!   because the server would never store them).
//! - `latin1` → MySQL's latin1, which is really Windows-1252.
//! - anything else → kept as raw bytes, never guessed at.
//!
//! The ID lists come from `information_schema.COLLATIONS` on MySQL 8.0.46.

/// How the bytes of a character column must be interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// The `binary` pseudo-charset: the bytes *are* the value.
    Binary,
    /// UTF-8 compatible (utf8mb4, utf8mb3, ascii).
    Utf8,
    /// MySQL `latin1` (= Windows-1252).
    Latin1,
    /// A charset we don't decode yet; the value is kept as raw bytes.
    Other,
}

pub const BINARY_COLLATION: u32 = 63;

pub fn encoding_of(collation: u32) -> Encoding {
    match collation {
        BINARY_COLLATION => Encoding::Binary,
        // utf8mb4
        45 | 46 | 224..=247 | 255..=323
        // utf8mb3
        | 33 | 76 | 83 | 192..=215 | 223
        // ascii
        | 11 | 65 => Encoding::Utf8,
        5 | 8 | 15 | 31 | 47 | 48 | 49 | 94 => Encoding::Latin1,
        _ => Encoding::Other,
    }
}

/// Decodes `bytes` as text in the given encoding.
///
/// Returns `None` when the encoding is not a text encoding we can decode
/// losslessly (`Binary`, `Other`). Returns `Some(Err(..))` for bytes that are
/// invalid in a known encoding.
pub fn decode_text(bytes: &[u8], encoding: Encoding) -> Option<Result<String, String>> {
    match encoding {
        Encoding::Utf8 => Some(
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|e| format!("invalid UTF-8 in a utf8 column: {e}")),
        ),
        Encoding::Latin1 => Some(Ok(bytes.iter().map(|&b| cp1252_char(b)).collect())),
        Encoding::Binary | Encoding::Other => None,
    }
}

/// Windows-1252 byte → char. 0x80–0x9F hold typographic characters (€, “, …);
/// the five unassigned bytes map to the matching C1 control code point, as
/// MySQL's own latin1 conversion does. Every other byte equals its code point.
fn cp1252_char(b: u8) -> char {
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    match b {
        0x80..=0x9F => HIGH[(b - 0x80) as usize],
        _ => b as char,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_collations() {
        assert_eq!(encoding_of(255), Encoding::Utf8); // utf8mb4_0900_ai_ci (8.0 default)
        assert_eq!(encoding_of(45), Encoding::Utf8); // utf8mb4_general_ci
        assert_eq!(encoding_of(33), Encoding::Utf8); // utf8mb3_general_ci
        assert_eq!(encoding_of(8), Encoding::Latin1); // latin1_swedish_ci
        assert_eq!(encoding_of(63), Encoding::Binary);
        assert_eq!(encoding_of(28), Encoding::Other); // gbk_chinese_ci
    }

    #[test]
    fn latin1_is_windows_1252() {
        let s = decode_text(&[b'c', 0xE9, 0x80], Encoding::Latin1)
            .unwrap()
            .unwrap();
        assert_eq!(s, "cé€");
    }

    #[test]
    fn invalid_utf8_is_reported_not_replaced() {
        assert!(decode_text(&[0xFF], Encoding::Utf8).unwrap().is_err());
    }

    #[test]
    fn binary_is_not_text() {
        assert!(decode_text(b"abc", Encoding::Binary).is_none());
    }
}
