//! TP2 - File Integrity Checker and IOC Matcher
//!
//! Command-line entry point. Responsible for:
//! * parsing the `--target`, `--ioc`, and `--report` arguments;
//! * loading the IOC list ([`ioc::load_iocs`]);
//! * scanning the target file or directory ([`scanner::scan_target`]);
//! * printing a summary to the terminal and writing the CSV report
//!   ([`report`]).
//!
//! The main execution path deliberately avoids `unwrap()` and `expect()`:
//! every fallible operation is matched explicitly and turned into a clean
//! error message followed by a non-zero exit code via [`std::process::exit`].

mod hashing;
mod ioc;
mod report;
mod scanner;
#[cfg(test)]
mod testutil;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

/// Parsed command-line arguments.
struct Args {
    target: PathBuf,
    ioc: PathBuf,
    report: PathBuf,
}

/// Text printed when required arguments are missing, matching section 10 of
/// the TP statement.
const USAGE: &str = "Usage:\n  tp2_integrity_checker --target <FILE_OR_DIRECTORY> --ioc <IOC_FILE> --report <REPORT_FILE>";

/// Parse `argv` (excluding the program name) into [`Args`].
///
/// Returns `None` if any of `--target`, `--ioc`, or `--report` is missing,
/// or if a flag is given without a following value. The caller is expected
/// to print [`USAGE`] in that case.
fn parse_args<I: IntoIterator<Item = String>>(argv: I) -> Option<Args> {
    let mut target: Option<PathBuf> = None;
    let mut ioc: Option<PathBuf> = None;
    let mut report: Option<PathBuf> = None;

    let mut iter = argv.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--target" => target = iter.next().map(PathBuf::from),
            "--ioc" => ioc = iter.next().map(PathBuf::from),
            "--report" => report = iter.next().map(PathBuf::from),
            _ => {
                // Unknown argument: ignored, so that the program degrades
                // gracefully instead of panicking on unexpected input.
            }
        }
    }

    Some(Args {
        target: target?,
        ioc: ioc?,
        report: report?,
    })
}

fn main() -> ExitCode {
    // Skip argv[0] (the program name itself).
    let argv: Vec<String> = env::args().skip(1).collect();

    let args = match parse_args(argv) {
        Some(args) => args,
        None => {
            println!("{USAGE}");
            return ExitCode::from(1);
        }
    };

    // Step 1: load the IOC list. A missing/unreadable IOC file is a hard
    // error: without it, no comparison is possible.
    let iocs = match ioc::load_iocs(&args.ioc) {
        Ok(iocs) => iocs,
        Err(err) => {
            eprintln!(
                "Error: could not read IOC file '{}': {err}",
                args.ioc.display()
            );
            return ExitCode::from(1);
        }
    };

    // Step 2: scan the target file or directory. `scan_target` never
    // panics: a missing target is reported as a `ScanStatus::Error` entry
    // in the results, so it shows up in the summary and CSV report.
    let results = scanner::scan_target(&args.target, &iocs);

    // Step 3: build and print the terminal summary.
    let summary = report::build_summary(&results, iocs.entries.len(), iocs.invalid_lines);
    report::print_summary(
        &args.target.display().to_string(),
        &args.ioc.display().to_string(),
        &args.report.display().to_string(),
        &summary,
        &results,
    );

    // Step 4: write the CSV report.
    match report::write_csv_report(&args.report, &results) {
        Ok(()) => {
            println!();
            println!("CSV report written to {}", args.report.display());
        }
        Err(err) => {
            eprintln!(
                "Error: could not write report file '{}': {err}",
                args.report.display()
            );
            return ExitCode::from(1);
        }
    }

    // If the target itself could not be scanned at all (e.g. it does not
    // exist), surface that as a non-zero exit code while still having
    // produced a report and a clear message.
    if results.len() == 1 && summary.files_scanned == 0 && summary.errors == 1 {
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_all_required_flags_in_order() {
        let argv = vec![
            "--target".to_string(),
            "samples/files".to_string(),
            "--ioc".to_string(),
            "samples/iocs.txt".to_string(),
            "--report".to_string(),
            "reports/scan_report.csv".to_string(),
        ];

        let args = parse_args(argv).expect("all required flags are present");
        assert_eq!(args.target, PathBuf::from("samples/files"));
        assert_eq!(args.ioc, PathBuf::from("samples/iocs.txt"));
        assert_eq!(args.report, PathBuf::from("reports/scan_report.csv"));
    }

    #[test]
    fn parse_args_accepts_flags_in_any_order() {
        let argv = vec![
            "--report".to_string(),
            "out.csv".to_string(),
            "--target".to_string(),
            "file.txt".to_string(),
            "--ioc".to_string(),
            "iocs.txt".to_string(),
        ];

        let args = parse_args(argv).expect("flags in any order should still parse");
        assert_eq!(args.target, PathBuf::from("file.txt"));
        assert_eq!(args.ioc, PathBuf::from("iocs.txt"));
        assert_eq!(args.report, PathBuf::from("out.csv"));
    }

    #[test]
    fn parse_args_returns_none_when_a_required_flag_is_missing() {
        let argv = vec!["--target".to_string(), "file.txt".to_string()];
        assert!(parse_args(argv).is_none());
    }

    #[test]
    fn parse_args_returns_none_for_empty_arguments() {
        let argv: Vec<String> = vec![];
        assert!(parse_args(argv).is_none());
    }
}
