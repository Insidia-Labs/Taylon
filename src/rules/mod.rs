//! Rule trait and registry.

mod python;

use std::path::Path;

use crate::finding::{Finding, Position, Severity};
use crate::lang::Language;

/// Everything a rule needs to inspect one parsed file.
pub struct FileContext<'a> {
    pub path: &'a Path,
    pub source: &'a str,
    pub tree: &'a tree_sitter::Tree,
}

impl FileContext<'_> {
    /// Text of a node, or "" if the byte range is not valid UTF-8.
    pub fn text(&self, node: tree_sitter::Node<'_>) -> &str {
        node.utf8_text(self.source.as_bytes()).unwrap_or("")
    }

    /// Build a finding for `node` from a rule's metadata.
    pub fn finding(
        &self,
        rule: &dyn Rule,
        node: tree_sitter::Node<'_>,
        message: impl Into<String>,
    ) -> Finding {
        let start = node.start_position();
        let snippet = self
            .source
            .lines()
            .nth(start.row)
            .unwrap_or("")
            .trim()
            .to_string();
        Finding {
            rule_id: rule.id(),
            severity: rule.severity(),
            cwe: rule.cwe(),
            message: message.into(),
            path: self.path.to_path_buf(),
            start: Position::from(start),
            end: Position::from(node.end_position()),
            snippet,
        }
    }
}

pub trait Rule: Send + Sync {
    /// Stable identifier, e.g. `py/no-eval`.
    fn id(&self) -> &'static str;
    fn severity(&self) -> Severity;
    fn cwe(&self) -> Option<u32>;
    fn description(&self) -> &'static str;
    fn language(&self) -> Language;
    fn check(&self, ctx: &FileContext<'_>) -> Vec<Finding>;
}

/// All built-in rules.
pub fn registry() -> Vec<Box<dyn Rule>> {
    python::rules()
}

/// Depth-first walk over every node in the tree.
pub(crate) fn walk(tree: &tree_sitter::Tree, mut visit: impl FnMut(tree_sitter::Node<'_>)) {
    let mut cursor = tree.walk();
    loop {
        visit(cursor.node());
        if cursor.goto_first_child() || cursor.goto_next_sibling() {
            continue;
        }
        loop {
            if !cursor.goto_parent() {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
        }
    }
}
