//! IOC (Indicator Of Compromise) file parsing.
//!
//! The IOC file is a simple text file with one indicator per line, using
//! the format:
//!
//! ```text
//! # hash,label
//! 44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b,Demo suspicious test sample
//! ```
//!
//! Rules applied while parsing:
//! * lines that are empty (after trimming whitespace) are skipped silently;
//! * lines starting with `#` are treated as comments and skipped silently;
//! * a valid entry line has the form `hash,label` where `hash` is exactly
//!   64 hexadecimal characters (see [`crate::hashing::is_valid_sha256`]);
//! * any other line is counted as an *invalid* line but does **not** stop
//!   the program.

use crate::hashing::is_valid_sha256;
use std::fs;
use std::io;
use std::path::Path;

/// A single known-bad hash loaded from the IOC file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocEntry {
    /// SHA-256 hash of the suspicious file, stored in lowercase.
    pub hash: String,
    /// Human-readable description associated with this indicator.
    pub label: String,
}

/// Result of parsing an IOC file: the list of valid entries plus the number
/// of lines that were ignored because they did not match the expected
/// format.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IocList {
    /// Valid `(hash, label)` indicators.
    pub entries: Vec<IocEntry>,
    /// Number of non-empty, non-comment lines that could not be parsed as a
    /// valid `hash,label` entry.
    pub invalid_lines: usize,
}

impl IocList {
    /// Look up an indicator by its SHA-256 hash (case-insensitive).
    ///
    /// Returns the label of the first matching entry, if any.
    pub fn find_label(&self, sha256: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.hash.eq_ignore_ascii_case(sha256))
            .map(|entry| entry.label.as_str())
    }
}

/// Read and parse the IOC file located at `path`.
///
/// # Errors
/// Returns a [`std::io::Error`] only if the file itself cannot be read
/// (for example, the path does not exist). Individual malformed *lines*
/// inside an otherwise readable file are never treated as a hard error:
/// they are simply counted in [`IocList::invalid_lines`].
pub fn load_iocs(path: &Path) -> Result<IocList, io::Error> {
    let content = fs::read_to_string(path)?;
    Ok(parse_iocs(&content))
}

/// Parse the textual content of an IOC file into an [`IocList`].
///
/// Split out from [`load_iocs`] so that the parsing logic itself can be
/// unit-tested without touching the filesystem.
fn parse_iocs(content: &str) -> IocList {
    let mut result = IocList::default();

    for raw_line in content.lines() {
        let line = raw_line.trim();

        // Skip empty lines and comments.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Expect exactly two comma-separated fields: hash and label.
        match line.split_once(',') {
            Some((hash_part, label_part)) => {
                let hash = hash_part.trim();
                let label = label_part.trim();

                if is_valid_sha256(hash) && !label.is_empty() {
                    result.entries.push(IocEntry {
                        hash: hash.to_ascii_lowercase(),
                        label: label.to_string(),
                    });
                } else {
                    result.invalid_lines += 1;
                }
            }
            None => {
                // No comma at all: cannot extract a hash/label pair.
                result.invalid_lines += 1;
            }
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reproduces the exact `samples/iocs.txt` content given in the TP
    /// statement: one comment line, one valid entry, one entry with a
    /// syntactically valid but "fake" hash, and one line that does not
    /// follow the `hash,label` format at all.
    const SAMPLE_IOC_FILE: &str = "\
# hash,label
44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b,Demo suspicious test sample
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,Fake known malware hash
INVALID_HASH_LINE_SHOULD_BE_IGNORED
";

    #[test]
    fn parses_valid_entries_and_skips_comments_and_blank_lines() {
        let parsed = parse_iocs(SAMPLE_IOC_FILE);

        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.invalid_lines, 1);

        assert_eq!(
            parsed.entries[0].hash,
            "44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b"
        );
        assert_eq!(parsed.entries[0].label, "Demo suspicious test sample");

        assert_eq!(
            parsed.entries[1].hash,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[test]
    fn invalid_line_without_comma_is_counted_but_does_not_panic() {
        let parsed = parse_iocs("INVALID_HASH_LINE_SHOULD_BE_IGNORED\n");
        assert_eq!(parsed.entries.len(), 0);
        assert_eq!(parsed.invalid_lines, 1);
    }

    #[test]
    fn find_label_is_case_insensitive() {
        let parsed = parse_iocs(SAMPLE_IOC_FILE);
        let upper = "44EA92BEC1F9E8AA690D8ACEDDF1294E9FB4A71D39769D6F383E3915AC76BB3B";

        assert_eq!(
            parsed.find_label(upper),
            Some("Demo suspicious test sample")
        );
        assert_eq!(parsed.find_label("not-a-real-hash"), None);
    }

    #[test]
    fn empty_file_produces_empty_list() {
        let parsed = parse_iocs("");
        assert_eq!(parsed.entries.len(), 0);
        assert_eq!(parsed.invalid_lines, 0);
    }
}
