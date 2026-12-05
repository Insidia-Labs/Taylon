//! Scanning pipeline: walk, parse, run rules.

mod parse;
mod runner;
mod walk;

pub use runner::{ScanError, ScanResult, scan};
pub use walk::{DEFAULT_MAX_FILE_BYTES, SourceFile, is_test_path};
