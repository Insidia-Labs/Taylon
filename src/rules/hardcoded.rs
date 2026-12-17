//! Hardcoded credentials: a string literal assigned to a name that looks
//! like a password, key or token. One rule shape, configured per language.

use tree_sitter::Node;

use super::{FileContext, Rule, naming};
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

pub const GO: &[Binding] = &[
    ("const_spec", "name", "value"),
    ("var_spec", "name", "value"),
    ("short_var_declaration", "left", "right"),
    ("assignment_statement", "left", "right"),
    ("keyed_element", "key", "value"),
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
        if ctx.is_test {
            return Vec::new();
        }
        let mut out = Vec::new();
        ctx.walk(|node| {
            let Some(secret) = self.binding(ctx, node) else {
                return;
            };
            if !looks_like_secret(&secret.value) {
                return;
            }
            let finding = ctx.finding(
                self,
                node,
                format!(
                    "Hardcoded credential in `{}`; load it from the environment or a secret store",
                    secret.name
                ),
            );
            let snippet = redact(&finding.snippet, ctx.text(secret.node), &secret.value);
            out.push(Finding { snippet, ..finding });
        });
        out
    }
}

/// A string literal bound to a credential-like name.
struct Secret<'t> {
    name: String,
    value: String,
    /// The value expression, as written in the source.
    node: Node<'t>,
}

impl HardcodedSecret {
    /// The binding at `node`, if it binds a string literal to a name that
    /// reads like a credential. The name is checked first: it is cheaper.
    fn binding<'t>(&self, ctx: &FileContext<'_>, node: Node<'t>) -> Option<Secret<'t>> {
        let (_, name_field, value_field) = self.bindings.iter().find(|b| b.0 == node.kind())?;
        let name_node = node.child_by_field_name(name_field)?;
        let name = match ctx.classify(name_node) {
            // `{"client_secret": "..."}`: the key is a string.
            StrExpr::Literal(key) => key,
            // `self.token`, `this.apiKey`: keep the last segment.
            _ => ctx.text(name_node).rsplit('.').next()?.to_string(),
        };
        if !is_secret_name(&name) {
            return None;
        }
        let value_node = node.child_by_field_name(value_field)?;
        let StrExpr::Literal(value) = ctx.classify(value_node) else {
            return None;
        };
        Some(Secret {
            name,
            value,
            node: value_node,
        })
    }
}

/// Never print the credential. Replace the value expression as written
/// (which may be several concatenated literals); if it is not on the
/// snippet line in one piece, drop the whole line.
fn redact(snippet: &str, written: &str, value: &str) -> String {
    if !written.is_empty() && snippet.contains(written) {
        snippet.replace(written, "\"****\"")
    } else if snippet.contains(value) {
        snippet.replace(value, "****")
    } else {
        "****".to_string()
    }
}

/// Words that mark a credential, matched as whole words of the name.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "token",
    "credential",
];

/// A last word that marks metadata about a secret rather than the secret.
const NOT_SECRET_SUFFIXES: &[&str] = &[
    "url", "uri", "path", "file", "dir", "name", "field", "header", "label", "prefix", "type",
    "id", "env", "length", "len", "pattern", "regex", "model", "provider", "mode", "scope",
    "count", "size", "limit", "ttl", "timeout",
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
    naming::has_word(name, SECRET_WORDS)
        && !naming::last_word(name).is_some_and(|w| NOT_SECRET_SUFFIXES.contains(&w.as_str()))
}

/// Placeholders, labels and plain words are not credentials.
fn looks_like_secret(value: &str) -> bool {
    if value.starts_with("-----BEGIN") && value.contains("PRIVATE KEY") {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    let placeholder = ["<", "${", "{{", "%("].iter().any(|p| value.starts_with(p))
        || PLACEHOLDER_WORDS.iter().any(|w| lower.contains(w));
    // A value with a credential word in it as a whole word is a label or an
    // identifier ("api_key", "inputTokens", "user-change-password");
    // "password123" and "SuperSecret1!" are not.
    let is_label = naming::has_word(value, SECRET_WORDS);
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
            "tokenizer",
            "token_count",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
    }

    #[test]
    fn secret_values() {
        for value in [
            "hunter22!",
            "k8Jd93LmQp2Zx7v",
            "a8f5f167f44f4964",
            "password123",
            "SuperSecret1!",
            "-----BEGIN PRIVATE KEY-----\\nMIIE",
        ] {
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
            "api_key",
            "inputTokens",
            "userForceChangePassword",
        ] {
            assert!(!looks_like_secret(value), "{value}");
        }
    }

    #[test]
    fn redaction_never_keeps_the_value() {
        assert_eq!(
            redact(r#"P = "ab" + "cd12""#, r#""ab" + "cd12""#, "abcd12"),
            r#"P = "****""#
        );
        assert_eq!(
            redact("P = 'x1y2z3'", "'x1y2z3'", "x1y2z3"),
            r#"P = "****""#
        );
        assert_eq!(redact("P = (", "(\n'x1' 'y2')", "x1y2"), "****");
    }
}
