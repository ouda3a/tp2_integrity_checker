//! Report generation: terminal summary and CSV report.

use crate::scanner::{ScanResult, ScanStatus};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

/// Aggregated counters used for the terminal summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    pub files_scanned: usize,
    pub ioc_entries_loaded: usize,
    pub invalid_ioc_lines: usize,
    pub matches_found: usize,
    pub errors: usize,
}

/// Build a [`Summary`] from the scan results plus the IOC-loading counters.
pub fn build_summary(
    results: &[ScanResult],
    ioc_entries_loaded: usize,
    invalid_ioc_lines: usize,
) -> Summary {
    let mut summary = Summary {
        ioc_entries_loaded,
        invalid_ioc_lines,
        ..Default::default()
    };

    for result in results {
        match &result.status {
            ScanStatus::Clean => summary.files_scanned += 1,
            ScanStatus::Match(_) => {
                summary.files_scanned += 1;
                summary.matches_found += 1;
            }
            ScanStatus::Error(_) => summary.errors += 1,
        }
    }

    summary
}

/// Print the human-readable terminal summary described in section 11 of the
/// TP statement.
pub fn print_summary(
    target: &str,
    ioc_path: &str,
    report_path: &str,
    summary: &Summary,
    results: &[ScanResult],
) {
    println!("TP2 File Integrity Checker and IOC Matcher");
    println!("Target: {target}");
    println!("IOC file: {ioc_path}");
    println!("Report: {report_path}");
    println!();
    println!("Summary:");
    println!("  * Files scanned: {}", summary.files_scanned);
    println!("  * IOC entries loaded: {}", summary.ioc_entries_loaded);
    println!("  * Invalid IOC lines: {}", summary.invalid_ioc_lines);
    println!("  * Matches found: {}", summary.matches_found);
    println!("  * Errors: {}", summary.errors);

    let matches: Vec<&ScanResult> = results
        .iter()
        .filter(|r| matches!(r.status, ScanStatus::Match(_)))
        .collect();

    if !matches.is_empty() {
        println!();
        println!("Matches:");
        for result in matches {
            if let ScanStatus::Match(label) = &result.status {
                println!("[ALERT] {}", result.path);
                if let Some(hash) = &result.sha256 {
                    println!("  SHA-256: {hash}");
                }
                println!("  IOC label: {label}");
            }
        }
    }

    let errors: Vec<&ScanResult> = results
        .iter()
        .filter(|r| matches!(r.status, ScanStatus::Error(_)))
        .collect();

    if !errors.is_empty() {
        println!();
        println!("Errors:");
        for result in errors {
            if let ScanStatus::Error(message) = &result.status {
                println!("[ERROR] {}: {}", result.path, message);
            }
        }
    }
}

/// Write the CSV report described in section 12 of the TP statement.
///
/// The CSV has the columns `path,sha256,status,label` where:
/// * `status` is one of `CLEAN`, `MATCH`, or `ERROR`;
/// * `sha256` is empty for files that could not be hashed;
/// * `label` is empty unless `status` is `MATCH`.
///
/// # Errors
/// Returns a [`std::io::Error`] if the report file cannot be created or
/// written to (for example, the parent directory does not exist).
pub fn write_csv_report(path: &Path, results: &[ScanResult]) -> Result<(), io::Error> {
    let mut file = File::create(path)?;

    writeln!(file, "path,sha256,status,label")?;

    for result in results {
        let sha256 = result.sha256.as_deref().unwrap_or("");
        let (status, label) = match &result.status {
            ScanStatus::Clean => ("CLEAN", String::new()),
            ScanStatus::Match(label) => ("MATCH", label.clone()),
            ScanStatus::Error(message) => ("ERROR", message.clone()),
        };

        writeln!(
            file,
            "{},{},{},{}",
            csv_escape(&result.path),
            sha256,
            status,
            csv_escape(&label)
        )?;
    }

    Ok(())
}

/// Escape a field for inclusion in a CSV file: if the field contains a
/// comma, double quote, or newline, wrap it in double quotes and escape any
/// inner double quotes by doubling them (standard CSV quoting).
fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::create_temp_dir;

    fn sample_results() -> Vec<ScanResult> {
        vec![
            ScanResult {
                path: "samples/files/clean_readme.txt".to_string(),
                sha256: Some(
                    "70bbeaa0f2d408a45827aa9d5bd58209564a5bd7b61d6c069267c9e9e35f97cd".to_string(),
                ),
                status: ScanStatus::Clean,
            },
            ScanResult {
                path: "samples/files/suspicious_dropper.txt".to_string(),
                sha256: Some(
                    "44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b".to_string(),
                ),
                status: ScanStatus::Match("Demo suspicious test sample".to_string()),
            },
            ScanResult {
                path: "missing.txt".to_string(),
                sha256: None,
                status: ScanStatus::Error("could not read file: not found".to_string()),
            },
        ]
    }

    #[test]
    fn build_summary_counts_each_category_correctly() {
        let results = sample_results();
        let summary = build_summary(&results, 2, 1);

        assert_eq!(summary.files_scanned, 2);
        assert_eq!(summary.matches_found, 1);
        assert_eq!(summary.errors, 1);
        assert_eq!(summary.ioc_entries_loaded, 2);
        assert_eq!(summary.invalid_ioc_lines, 1);
    }

    #[test]
    fn write_csv_report_produces_expected_header_and_rows() {
        let dir = create_temp_dir();
        let report_path = dir.join("scan_report.csv");

        let results = sample_results();
        write_csv_report(&report_path, &results).expect("writing CSV report should succeed");

        let content = std::fs::read_to_string(&report_path).expect("reading CSV report");
        let mut lines = content.lines();

        assert_eq!(lines.next(), Some("path,sha256,status,label"));
        assert_eq!(
            lines.next(),
            Some("samples/files/clean_readme.txt,70bbeaa0f2d408a45827aa9d5bd58209564a5bd7b61d6c069267c9e9e35f97cd,CLEAN,")
        );
        assert!(lines
            .next()
            .unwrap()
            .contains("MATCH,Demo suspicious test sample"));
        assert!(lines.next().unwrap().starts_with("missing.txt,,ERROR,"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_escape_quotes_fields_containing_commas() {
        assert_eq!(csv_escape("no special chars"), "no special chars");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
}
