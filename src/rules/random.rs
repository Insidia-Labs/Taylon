//! Non-cryptographic random numbers used for security values.
//!
//! `Math.random()` for a jitter delay is fine; for a reset token it is not.
//! Without types the only signal is where the value goes, so this rule
//! flags a weak RNG call only when the name it is bound to (a variable,
//! property or the enclosing function it is returned from) reads like a
//! security value.

use tree_sitter::Node;

use super::call::{Sink, matching_calls};
use super::{FileContext, Rule, naming};
use crate::enums::{Language, Severity};
use crate::finding::Finding;

/// (node kind, field holding the name the value is bound to).
pub type Namer = (&'static str, &'static str);

pub const PYTHON: &[Namer] = &[
    ("assignment", "left"),
    ("keyword_argument", "name"),
    ("function_definition", "name"),
];

pub const JAVASCRIPT: &[Namer] = &[
    ("variable_declarator", "name"),
    ("assignment_expression", "left"),
    ("pair", "key"),
    ("public_field_definition", "name"),
    ("field_definition", "property"),
    ("function_declaration", "name"),
    ("method_definition", "name"),
];

pub const JAVA: &[Namer] = &[
    ("variable_declarator", "name"),
    ("assignment_expression", "left"),
    ("method_declaration", "name"),
];

pub const GO: &[Namer] = &[
    ("const_spec", "name"),
    ("var_spec", "name"),
    ("short_var_declaration", "left"),
    ("assignment_statement", "left"),
    ("keyed_element", "key"),
    ("function_declaration", "name"),
    ("method_declaration", "name"),
];

pub struct InsecureRandom {
    pub id: &'static str,
    pub language: Language,
    /// The weak RNG calls.
    pub sinks: &'static [Sink],
    pub namers: &'static [Namer],
}

impl Rule for InsecureRandom {
    fn id(&self) -> &'static str {
        self.id
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn cwe(&self) -> Option<u32> {
        Some(338)
    }
    fn language(&self) -> Language {
        self.language
    }

    fn check(&self, ctx: &FileContext<'_>) -> Vec<Finding> {
        if ctx.is_test {
            return Vec::new();
        }
        matching_calls(ctx, self.sinks)
            .filter_map(|call| {
                let name = self.bound_name(ctx, call.node)?;
                is_security_name(&name).then(|| {
                    ctx.finding(
                        self,
                        call.node,
                        format!(
                            "Predictable random value used for `{name}`; use a cryptographic RNG"
                        ),
                    )
                })
            })
            .collect()
    }
}

impl InsecureRandom {
    /// The name the value of `node` ends up in, if it can be seen locally:
    /// the nearest binding in the same statement or, through a `return`,
    /// the enclosing function's name.
    fn bound_name(&self, ctx: &FileContext<'_>, node: Node<'_>) -> Option<String> {
        let mut returning = false;
        let mut current = node.parent();
        while let Some(n) = current {
            if let Some((_, field)) = self.namers.iter().find(|(k, _)| *k == n.kind()) {
                let name = ctx.text(n.child_by_field_name(field)?);
                return Some(name.rsplit('.').next().unwrap_or(name).to_string());
            }
            if n.kind() == "return_statement" {
                returning = true;
            } else if !returning && is_boundary(n.kind()) {
                return None;
            }
            current = n.parent();
        }
        None
    }
}

/// Nodes past which a value is no longer "this expression's" value.
fn is_boundary(kind: &str) -> bool {
    kind.ends_with("_statement")
        || matches!(
            kind,
            "block" | "statement_block" | "module" | "program" | "class_body" | "jsx_expression"
        )
}

/// Words that mark a value as security-relevant, matched as whole words.
const SECURITY_WORDS: &[&str] = &[
    "token", "secret", "password", "passwd", "nonce", "salt", "otp", "apikey", "session", "csrf",
];

fn is_security_name(name: &str) -> bool {
    naming::has_word(name, SECURITY_WORDS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_names() {
        for name in [
            "resetToken",
            "make_reset_token",
            "SESSION_ID",
            "csrf",
            "salt",
        ] {
            assert!(is_security_name(name), "{name}");
        }
        for name in [
            "jitter",
            "delay",
            "key",
            "sample",
            "index",
            "footprint",
            "tokenizer",
        ] {
            assert!(!is_security_name(name), "{name}");
        }
    }
}
