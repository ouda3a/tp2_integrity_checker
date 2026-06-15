# TP2 — File Integrity Checker and IOC Matcher (Rust)

Module 7.1 — Programming with Rust — 2025–2026
Student: ft (GitHub: `ouda3a`, student ID: 21070)

## 1. Overview

`tp2_integrity_checker` is a small command-line tool written in Rust. It is
part of a defensive-security workflow:

1. it walks through a target file or directory;
2. it calculates the **SHA-256** hash of every regular file it finds;
3. it compares each hash against a local list of **Indicators of
   Compromise (IOCs)** — known-bad SHA-256 hashes with a human-readable
   label;
4. it prints a terminal summary and writes a **CSV report** with one row
   per scanned file.

This is *not* an antivirus. It is a teaching exercise in safe Rust systems
programming: reading files, walking directories, hashing, parsing untrusted
input, and error handling without panicking.

## 2. Project layout

```
tp2_integrity_checker/
├── Cargo.toml
├── README.md
├── src/
│   ├── main.rs        # CLI argument parsing and orchestration
│   ├── hashing.rs      # SHA-256 hashing + hash-format validation
│   ├── ioc.rs           # IOC file parsing
│   ├── scanner.rs       # File/directory scanning logic
│   ├── report.rs        # Terminal summary + CSV report generation
│   └── testutil.rs       # Test-only helpers (temp files/dirs)
├── samples/
│   ├── files/            # Sample target files
│   │   ├── clean_readme.txt
│   │   ├── notes.txt
│   │   └── suspicious_dropper.txt
│   └── iocs.txt          # Sample IOC list
├── reports/
│   └── scan_report.csv   # Generated CSV report (sample run)
├── screenshots/          # Execution evidence used in the PDF report
└── report/
    └── TP2_Report.pdf
```

## 3. Running the tool

All commands are meant to be run inside the provided Docker Compose
environment, from `/workspace/tp2_integrity_checker`.

```bash
cargo check
cargo build
cargo run -- --target samples/files --ioc samples/iocs.txt --report reports/scan_report.csv
```

### Command-line interface

```
tp2_integrity_checker --target <FILE_OR_DIRECTORY> --ioc <IOC_FILE> --report <REPORT_FILE>
```

* `--target` — a single file or a directory whose regular files will be
  scanned (one level deep, no recursion).
* `--ioc` — path to the IOC list (see format below).
* `--report` — path to the CSV report that will be written.

If any of the three flags is missing, the program prints a usage message
and exits with a non-zero status code, without panicking:

```
Usage:
  tp2_integrity_checker --target <FILE_OR_DIRECTORY> --ioc <IOC_FILE> --report <REPORT_FILE>
```

## 4. IOC file format

```
# hash,label
44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b,Demo suspicious test sample
```

* Lines starting with `#` and empty lines are ignored silently.
* A valid entry is `<64-hex-char-sha256>,<label>`.
* Any other non-empty, non-comment line is counted as an **invalid line**
  but does not stop the program.

## 5. CSV report format

```
path,sha256,status,label
samples/files/clean_readme.txt,70bbeaa0f2d408a45827aa9d5bd58209564a5bd7b61d6c069267c9e9e35f97cd,CLEAN,
samples/files/notes.txt,1888673b4c962129e57b54b81fda2f967c52f87c28e9d7908e5fba0dfed097e3,CLEAN,
samples/files/suspicious_dropper.txt,44ea92bec1f9e8aa690d8aceddf1294e9fb4a71d39769d6f383e3915ac76bb3b,MATCH,Demo suspicious test sample
```

`status` is one of `CLEAN`, `MATCH`, or `ERROR`. For `ERROR` rows, the
`sha256` column is empty and the `label` column contains the error message.

## 6. Quality checks

```bash
cargo fmt -- --check
cargo clippy -- -D warnings
cargo test
```

* `cargo fmt -- --check` — passes (no formatting diffs).
* `cargo clippy -- -D warnings` — passes (zero warnings).
* `cargo test` — 19 unit tests, all passing, covering hashing, IOC parsing,
  scanning (clean / match / missing target / directory), CSV report
  generation, and CLI argument parsing.

## 7. Design notes

* No `unsafe` code anywhere.
* No uncontrolled `unwrap()` / `expect()` on the main execution path:
  every fallible operation (`File::open`, `fs::read_dir`,
  `fs::read_to_string`, `File::create`, ...) is matched explicitly and
  turned into either a `ScanStatus::Error` entry or a clean error message
  on `stderr` with a non-zero exit code.
* SHA-256 only (via the `sha2` crate), never MD5 or SHA-1.
* Files are hashed by streaming 64 KiB chunks, so the tool does not need to
  load entire files into memory.
