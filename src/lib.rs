//! Taylon: a lean static security scanner.

pub mod cli;
pub mod enums;
pub mod finding;
pub mod lang;
pub mod report;
pub mod rules;
pub mod scan;

/// Process exit codes shared with CI.
pub mod exit {
    /// Scan completed and found nothing.
    pub const CLEAN: u8 = 0;
    /// Scan completed and reported findings.
    pub const FINDINGS: u8 = 1;
    /// Scan could not complete (bad path, unreadable files, ...).
    pub const ERROR: u8 = 2;
}
