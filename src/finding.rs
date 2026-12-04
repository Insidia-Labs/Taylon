//! Findings produced by rules.

use std::path::PathBuf;

use serde::Serialize;

use crate::enums::Severity;

/// A 1-based source position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl From<tree_sitter::Point> for Position {
    fn from(p: tree_sitter::Point) -> Self {
        Position {
            line: p.row + 1,
            column: p.column + 1,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub cwe: Option<u32>,
    pub message: String,
    pub path: PathBuf,
    pub start: Position,
    pub end: Position,
    /// The source line containing `start`, trimmed.
    pub snippet: String,
}

impl Finding {
    /// Sort key: path, then position, then rule id.
    pub fn sort_key(&self) -> (&PathBuf, Position, &'static str) {
        (&self.path, self.start, self.rule_id)
    }
}
