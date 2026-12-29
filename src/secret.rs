//! Secret buffer helpers: zeroizing wrappers and digesting.
//!
//! Every secret buffer in the process is a `Zeroizing<String>` or
//! `Zeroizing<Vec<u8>>`. Nothing here formats or logs secret content.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Zeroizing string alias used for all textual secrets.
pub type SecretString = Zeroizing<String>;

/// Zeroizing byte buffer alias used for raw secret payloads.
pub type SecretBytes = Zeroizing<Vec<u8>>;

/// Wrap a string in `Zeroizing`.
pub fn secret_string(s: impl Into<String>) -> SecretString {
    Zeroizing::new(s.into())
}

/// Wrap bytes in `Zeroizing`.
pub fn secret_bytes(b: impl Into<Vec<u8>>) -> SecretBytes {
    Zeroizing::new(b.into())
}

/// SHA-256 digest of `data`, as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Strip trailing `\n` bytes, mirroring shell `$(...)` command substitution
/// and the reference broker's `rstrip(b"\n")` for literal values.
pub fn strip_trailing_newlines(s: &str) -> &str {
    s.trim_end_matches('\n')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn strip_newlines_only_trailing() {
        assert_eq!(strip_trailing_newlines("a\nb\n\n"), "a\nb");
        assert_eq!(strip_trailing_newlines("abc"), "abc");
        assert_eq!(strip_trailing_newlines("\n\n"), "");
    }
}
