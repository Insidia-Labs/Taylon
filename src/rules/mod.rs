//! Rule trait and registry.

pub mod call;
mod go;
mod hardcoded;
mod java;
mod javascript;
mod naming;
mod python;
mod random;

use std::cell::OnceCell;
use std::path::Path;

use tree_sitter::{Node, Tree};

use crate::enums::{Language, Severity};
use crate::finding::{Finding, Position};
use crate::lang::syntax::{self, Call, StrExpr};

/// Longest snippet printed for a finding, in characters.
const MAX_SNIPPET_CHARS: usize = 200;

/// Everything a rule needs to inspect one parsed file.
pub struct FileContext<'a> {
    pub path: &'a Path,
    pub language: Language,
    pub source: &'a str,
    pub tree: &'a Tree,
    /// Test code (see `scan::is_test_path`). Rules about credentials and
    /// randomness skip it: test values are fake by design.
    pub is_test: bool,
    /// Calls are extracted once per file and shared by every rule.
    calls: OnceCell<Vec<Call<'a>>>,
}

impl<'a> FileContext<'a> {
    pub fn new(path: &'a Path, language: Language, source: &'a str, tree: &'a Tree) -> Self {
        FileContext {
            path,
            language,
            source,
            tree,
            is_test: false,
            calls: OnceCell::new(),
        }
    }

    /// Mark the file as test code.
    pub fn with_test(self, is_test: bool) -> Self {
        FileContext { is_test, ..self }
    }

    /// Text of a node, or "" if the byte range is not valid UTF-8.
    pub fn text(&self, node: Node<'_>) -> &'a str {
        syntax::text(node, self.source)
    }

    /// Every call in the file, with import aliases resolved.
    pub fn calls(&self) -> &[Call<'a>] {
        self.calls.get_or_init(|| {
            let root = self.tree.root_node();
            let aliases = self.language.aliases(root, self.source);
            self.language.calls(root, self.source, &aliases)
        })
    }

    /// What a (possibly string-valued) expression is made of.
    pub fn classify(&self, node: Node<'_>) -> StrExpr {
        self.language.classify(node, self.source)
    }

    /// Visit every node in the file.
    pub fn walk(&self, visit: impl FnMut(Node<'a>)) {
        syntax::walk(self.tree.root_node(), visit);
    }

    /// Build a finding for `node` from a rule's metadata.
    pub fn finding(&self, rule: &dyn Rule, node: Node<'_>, message: impl Into<String>) -> Finding {
        let start = node.start_position();
        let line = self.source.lines().nth(start.row).unwrap_or("").trim();
        let snippet = match line.char_indices().nth(MAX_SNIPPET_CHARS) {
            // Minified or generated code: keep the report readable.
            Some((cut, _)) => format!("{}...", &line[..cut]),
            None => line.to_string(),
        };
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
    /// The language family the rule applies to (`JavaScript` covers TS).
    fn language(&self) -> Language;
    fn check(&self, ctx: &FileContext<'_>) -> Vec<Finding>;
}

/// All built-in rules.
pub fn registry() -> Vec<&'static dyn Rule> {
    let mut rules = python::rules();
    rules.extend(javascript::rules());
    rules.extend(java::rules());
    rules.extend(go::rules());
    rules
}
