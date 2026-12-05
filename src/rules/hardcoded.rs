//! Hardcoded credentials: a string literal assigned to a name that looks
//! like a password, key or token. One rule shape, configured per language.

use tree_sitter::Node;

use super::{FileContext, Rule};
use crate::enums::{Language, Severity};
use crate::finding::Finding;
use crate::lang::syntax::StrExpr;

/// (node kind, field holding the name, field holding the value).
pub type Binding = (&'static str, &'static str, &'static str);

pub const PYTHON: &[Binding] = &[
    ("assignment", "left", "right"),
    ("keyword_argument", "name", "value"),
    ("pair", "key", "value"),
    ("default_parameter", "name", "value"),
    ("typed_default_parameter", "name", "value"),
];

pub const JAVASCRIPT: &[Binding] = &[
    ("variable_declarator", "name", "value"),
    ("assignment_expression", "left", "right"),
    ("pair", "key", "value"),
    ("field_definition", "property", "value"),
    ("public_field_definition", "name", "value"),
];

pub const JAVA: &[Binding] = &[
    ("variable_declarator", "name", "value"),
    ("assignment_expression", "left", "right"),
];

pub struct HardcodedSecret {
    pub id: &'static str,
    pub language: Language,
    pub bindings: &'static [Binding],
}

impl Rule for HardcodedSecret {
    fn id(&self) -> &'static str {
        self.id
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<u32> {
        Some(798)
    }
    fn language(&self) -> Language {
        self.language
    }

    fn check(&self, ctx: &FileContext<'_>) -> Vec<Finding> {
        let mut out = Vec::new();
        ctx.walk(|node| {
            let Some((name, value)) = self.binding(ctx, node) else {
                return;
            };
            if ctx.is_test || !is_secret_name(&name) || !looks_like_secret(&value) {
                return;
            }
            let finding = ctx.finding(
                self,
                node,
                format!("Hardcoded credential in `{name}`; load it from the environment or a secret store"),
            );
            // Never print the credential itself.
            let snippet = finding.snippet.replace(&value, "****");
            out.push(Finding { snippet, ..finding });
        });
        out
    }
}

impl HardcodedSecret {
    /// (name, literal value) if `node` binds a string literal to a name.
    fn binding(&self, ctx: &FileContext<'_>, node: Node<'_>) -> Option<(String, String)> {
        let (_, name_field, value_field) = self.bindings.iter().find(|b| b.0 == node.kind())?;
        let StrExpr::Literal(value) = ctx.classify(node.child_by_field_name(value_field)?) else {
            return None;
        };
        let name_node = node.child_by_field_name(name_field)?;
        let name = match ctx.classify(name_node) {
            // `{"client_secret": "..."}`: the key is a string.
            StrExpr::Literal(key) => key,
            // `self.token`, `this.apiKey`: keep the last segment.
            _ => ctx.text(name_node).rsplit('.').next()?.to_string(),
        };
        Some((name, value))
    }
}

/// Words that mark a credential, matched after lowercasing and dropping
/// `_` and `-` (so `apiKey`, `API_KEY` and `api-key` all match).
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "token",
    "credential",
];

/// Names that hold metadata about a secret rather than the secret.
const NOT_SECRET_SUFFIXES: &[&str] = &[
    "url", "uri", "path", "file", "dir", "name", "field", "header", "label", "prefix", "type",
    "id", "env", "length", "len", "pattern", "regex", "model", "provider", "mode", "scope",
];

/// Words that mark a value as a stand-in, not a real credential.
const PLACEHOLDER_WORDS: &[&str] = &[
    "example",
    "placeholder",
    "your",
    "xxxx",
    "****",
    "dummy",
    "test",
    "fake",
    "mock",
    "sample",
    "redacted",
    "changeit",
];

fn is_secret_name(name: &str) -> bool {
    let norm: String = name
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| norm.contains(w))
        && !NOT_SECRET_SUFFIXES.iter().any(|s| norm.ends_with(s))
}

/// Placeholders, labels and env-var names are not credentials.
fn looks_like_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let placeholder = ["<", "${", "{{", "%("].iter().any(|p| value.starts_with(p))
        || PLACEHOLDER_WORDS.iter().any(|w| lower.contains(w));
    // A value that names a credential ("password") is a label, not a secret.
    let is_label = SECRET_WORDS.iter().any(|w| lower.contains(w));
    value.len() >= 6
        && !value.contains(char::is_whitespace)
        && !value.contains("://")
        && mixes_character_classes(value)
        && !placeholder
        && !is_label
}

/// Real credentials mix at least two of: lowercase, uppercase, digits,
/// symbols. Words joined by `-`, `_` or `.` (`same-origin`, `not-needed`,
/// `API_KEY`) do not count: those separators are not symbols here.
fn mixes_character_classes(value: &str) -> bool {
    let has = |test: fn(char) -> bool| value.chars().any(test);
    let classes = [
        has(|c| c.is_ascii_lowercase()),
        has(|c| c.is_ascii_uppercase()),
        has(|c| c.is_ascii_digit()),
        has(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.')),
    ];
    classes.iter().filter(|c| **c).count() >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names() {
        for name in [
            "DB_PASSWORD",
            "apiKey",
            "client-secret",
            "auth_token",
            "PRIVATE_KEY",
        ] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in [
            "TOKEN_URL",
            "password_field",
            "username",
            "API_KEY_HEADER",
            "secret_id",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
    }

    #[test]
    fn secret_values() {
        for value in ["hunter22!", "k8Jd93LmQp2Zx7v", "a8f5f167f44f4964"] {
            assert!(looks_like_secret(value), "{value}");
        }
        for value in [
            "",
            "abc",
            "DB_PASSWORD",
            "<set me>",
            "your-key-here",
            "password",
            "https://x",
            "not-needed",
            "same-origin",
            "sk-test-key123",
        ] {
            assert!(!looks_like_secret(value), "{value}");
        }
    }
}
