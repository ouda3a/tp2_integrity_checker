//! Hashing utilities for the TP2 integrity checker.
//!
//! This module is responsible for two things:
//! 1. Calculating the SHA-256 digest of a file, in a memory-efficient way
//!    (by streaming the file in fixed-size chunks instead of loading the
//!    whole file into memory).
//! 2. Validating that a string "looks like" a SHA-256 hash, which is used
//!    when parsing the IOC file (see `ioc.rs`).

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Size of the read buffer used while streaming a file's content into the
/// hasher. 64 KiB is a good balance between memory usage and syscall count.
const CHUNK_SIZE: usize = 64 * 1024;

/// Calculate the SHA-256 hash of the file at `path` and return it as a
/// lowercase hexadecimal string (64 characters).
///
/// The file is streamed in chunks of [`CHUNK_SIZE`] bytes so that even very
/// large files do not need to be loaded into memory at once.
///
/// # Errors
/// Returns a [`std::io::Error`] if the file cannot be opened or read
/// (for example, it does not exist or the current user does not have the
/// required permissions). The caller is expected to handle this error and
/// convert it into a [`crate::scanner::ScanStatus::Error`] entry instead of
/// panicking.
pub fn hash_file_sha256(path: &Path) -> Result<String, io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; CHUNK_SIZE];

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let digest = hasher.finalize();
    Ok(format!("{digest:x}"))
}

/// Return `true` only if `value` is exactly 64 hexadecimal characters
/// (`0-9`, `a-f`, `A-F`).
///
/// This is used to validate both lines coming from the IOC file and hashes
/// calculated locally, so that malformed entries can be rejected without
/// causing a panic.
pub fn is_valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::write_temp_file;

    #[test]
    fn validates_correct_sha256_strings() {
        let valid = "44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b";
        assert!(is_valid_sha256(valid));

        // Uppercase hex digits are valid hexadecimal characters too.
        let valid_upper = "44EA92BEC1F9E8AA690D8ACEDDF1294E9FB4A71D39769D6F383E3915AC76BB3B";
        assert!(is_valid_sha256(valid_upper));
    }

    #[test]
    fn rejects_wrong_length_or_non_hex_strings() {
        // Too short.
        assert!(!is_valid_sha256("44ea92bec1f9e8aa690d8aceddf1294e"));

        // Right length, but contains a non-hex character ('g').
        let bad = "44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3g";
        assert!(!is_valid_sha256(bad));

        // Empty string.
        assert!(!is_valid_sha256(""));
    }

    #[test]
    fn hashes_known_file_content_correctly() {
        // This matches the "clean_readme.txt" sample from the TP statement.
        let path = write_temp_file("Welcome to TP2 Rust integrity lab.\n");

        let hash = hash_file_sha256(&path).expect("hashing should succeed");
        assert_eq!(
            hash,
            "70bbeaa0f2d408a45827aa9d5bd58209564a5bd7b61d6c069267c9e9e35f97cd"
        );
        assert!(is_valid_sha256(&hash));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn returns_io_error_for_missing_file() {
        let missing = Path::new("this/path/does/not/exist.txt");
        let result = hash_file_sha256(missing);
        assert!(result.is_err());
    }
}
