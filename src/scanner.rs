//! Directory / file scanning logic.
//!
//! This module ties [`crate::hashing`] and [`crate::ioc`] together: for each
//! regular file found under the scan target, it calculates the SHA-256
//! hash and checks whether it matches a known IOC.

use crate::hashing::hash_file_sha256;
use crate::ioc::IocList;
use std::fs;
use std::path::{Path, PathBuf};

/// Outcome of scanning a single file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    /// The file's hash was calculated successfully and does **not** match
    /// any IOC entry.
    Clean,
    /// The file's hash matches an IOC entry. The associated [`String`] is
    /// the label of the matching indicator.
    Match(String),
    /// The file could not be hashed (for example, a permission error).
    /// The associated [`String`] contains a human-readable description of
    /// the problem.
    Error(String),
}

/// Result of scanning a single file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    /// Path of the scanned file, as a string (for easy display / CSV
    /// output).
    pub path: String,
    /// SHA-256 hash of the file, if it could be calculated.
    pub sha256: Option<String>,
    /// Outcome of the scan for this file.
    pub status: ScanStatus,
}

/// Scan `target`, which can be either a single file or a directory.
///
/// * If `target` is a regular file, it is scanned directly.
/// * If `target` is a directory, every regular file directly inside it is
///   scanned (sub-directories are listed but not recursed into, in line
///   with the mandatory requirements of the TP; recursive scanning is a
///   bonus task).
/// * If `target` does not exist or is neither a file nor a directory, a
///   single [`ScanResult`] with [`ScanStatus::Error`] is returned describing
///   the problem, instead of panicking.
///
/// Each entry's hash is compared against `iocs` and the corresponding
/// [`ScanStatus`] (`Clean`, `Match`, or `Error`) is set accordingly.
pub fn scan_target(target: &Path, iocs: &IocList) -> Vec<ScanResult> {
    if target.is_file() {
        return vec![scan_file(target, iocs)];
    }

    if target.is_dir() {
        let entries = match fs::read_dir(target) {
            Ok(entries) => entries,
            Err(err) => {
                return vec![ScanResult {
                    path: target.display().to_string(),
                    sha256: None,
                    status: ScanStatus::Error(format!(
                        "unable to read directory '{}': {err}",
                        target.display()
                    )),
                }]
            }
        };

        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                paths.push(path);
            }
        }
        // Sort for a deterministic, reproducible report.
        paths.sort();

        return paths.iter().map(|path| scan_file(path, iocs)).collect();
    }

    // Neither a file nor a directory: most likely the path does not exist.
    vec![ScanResult {
        path: target.display().to_string(),
        sha256: None,
        status: ScanStatus::Error(format!(
            "target '{}' does not exist or is not accessible",
            target.display()
        )),
    }]
}

/// Scan a single regular file: hash it, then compare the hash against the
/// loaded IOC list.
fn scan_file(path: &Path, iocs: &IocList) -> ScanResult {
    let path_string = path.display().to_string();

    match hash_file_sha256(path) {
        Ok(hash) => {
            let status = match iocs.find_label(&hash) {
                Some(label) => ScanStatus::Match(label.to_string()),
                None => ScanStatus::Clean,
            };
            ScanResult {
                path: path_string,
                sha256: Some(hash),
                status,
            }
        }
        Err(err) => ScanResult {
            path: path_string,
            sha256: None,
            status: ScanStatus::Error(format!("could not read file: {err}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ioc::IocEntry;
    use crate::testutil::{create_temp_dir, write_temp_file};
    use std::io::Write;

    fn iocs_with_one_match() -> IocList {
        IocList {
            entries: vec![IocEntry {
                hash: "44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b"
                    .to_string(),
                label: "Demo suspicious test sample".to_string(),
            }],
            invalid_lines: 0,
        }
    }

    #[test]
    fn scanning_a_single_clean_file_returns_clean_status() {
        let path = write_temp_file("Welcome to TP2 Rust integrity lab.\n");

        let iocs = iocs_with_one_match();
        let results = scan_target(&path, &iocs);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, ScanStatus::Clean);
        assert!(results[0].sha256.is_some());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scanning_a_matching_file_returns_match_status_with_label() {
        let path = write_temp_file("MALWARE-TEST-SAMPLE-TP2\n");

        let iocs = iocs_with_one_match();
        let results = scan_target(&path, &iocs);

        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].status,
            ScanStatus::Match("Demo suspicious test sample".to_string())
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scanning_a_directory_returns_one_result_per_regular_file() {
        let dir = create_temp_dir();

        let mut f1 = std::fs::File::create(dir.join("a.txt")).unwrap();
        write!(f1, "hello").unwrap();

        let mut f2 = std::fs::File::create(dir.join("b.txt")).unwrap();
        write!(f2, "world").unwrap();

        let iocs = IocList::default();
        let results = scan_target(&dir, &iocs);

        assert_eq!(results.len(), 2);
        for r in &results {
            assert_eq!(r.status, ScanStatus::Clean);
            assert!(r.sha256.is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scanning_a_missing_path_returns_a_single_error_result() {
        let missing = Path::new("this/path/does/not/exist");
        let iocs = IocList::default();
        let results = scan_target(missing, &iocs);

        assert_eq!(results.len(), 1);
        assert!(results[0].sha256.is_none());
        match &results[0].status {
            ScanStatus::Error(_) => {}
            other => panic!("expected ScanStatus::Error, got {other:?}"),
        }
    }
}
