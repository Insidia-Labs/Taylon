//! Languages Taylon can parse, and their syntax adapters.

mod go;
mod java;
pub(crate) mod javascript;
mod python;
pub mod syntax;

use std::path::Path;

use tree_sitter::Node;

pub use crate::enums::Language;
use syntax::{Aliases, Call, StrExpr};

impl Language {
    /// Detect a language from a file extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()? {
            "py" | "pyi" => Some(Language::Python),
            "js" | "mjs" | "cjs" | "jsx" => Some(Language::JavaScript),
            "ts" | "mts" | "cts" => Some(Language::TypeScript),
            "tsx" => Some(Language::Tsx),
            "java" => Some(Language::Java),
            "go" => Some(Language::Go),
            _ => None,
        }
    }

    pub fn grammar(self) -> tree_sitter::Language {
        match self {
            Language::Python => tree_sitter_python::LANGUAGE.into(),
            Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Language::Java => tree_sitter_java::LANGUAGE.into(),
            Language::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }

    /// The language whose rules apply: TypeScript and TSX use JavaScript's.
    pub fn family(self) -> Language {
        match self {
            Language::TypeScript | Language::Tsx => Language::JavaScript,
            other => other,
        }
    }

    /// Import aliases declared anywhere in the file.
    pub fn aliases(self, root: Node<'_>, source: &str) -> Aliases {
        match self.family() {
            Language::Python => python::aliases(root, source),
            Language::JavaScript => javascript::aliases(root, source),
            Language::Go => go::aliases(root, source),
            _ => Aliases::new(),
        }
    }

    /// Every call and constructor invocation in the file, in source order.
    pub fn calls<'t>(self, root: Node<'t>, source: &str, aliases: &Aliases) -> Vec<Call<'t>> {
        let mut out = Vec::new();
        syntax::walk(root, |node| {
            let call = match self.family() {
                Language::Python => python::call(node, source, aliases),
                Language::JavaScript => javascript::call(node, source, aliases),
                Language::Go => go::call(node, source, aliases),
                _ => java::call(node, source),
            };
            out.extend(call);
        });
        out
    }

    /// What a (possibly string-valued) expression is made of.
    pub fn classify(self, node: Node<'_>, source: &str) -> StrExpr {
        match self.family() {
            Language::Python => python::classify(node, source),
            Language::JavaScript => javascript::classify(node, source),
            Language::Go => go::classify(node, source),
            _ => java::classify(node, source),
        }
    }
}
