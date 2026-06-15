//! Small helpers used only by unit tests, to create throwaway files and
//! directories under the system temporary directory without depending on
//! an external crate.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Build a unique path under the system temporary directory, prefixed with
/// `prefix`. The path itself is not created.
fn unique_path(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = COUNTER.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();

    std::env::temp_dir().join(format!("tp2_{prefix}_{pid}_{nanos}_{count}"))
}

/// Create a temporary file containing `content` and return its path.
pub fn write_temp_file(content: &str) -> PathBuf {
    let path = unique_path("file");
    fs::write(&path, content).expect("test setup: failed to write temp file");
    path
}

/// Create an empty temporary directory and return its path.
pub fn create_temp_dir() -> PathBuf {
    let path = unique_path("dir");
    fs::create_dir_all(&path).expect("test setup: failed to create temp dir");
    path
}
