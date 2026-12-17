//! Rules written as data: "a call to one of these callees, when these
//! conditions on its arguments hold", optionally plus a check on other
//! nodes (assignments, object properties, decorators...).

use tree_sitter::Node;

use super::{FileContext, Rule};
use crate::enums::{Language, Severity};
use crate::finding::Finding;
use crate::lang::syntax::{Call, StrExpr, code_text};

/// A condition on a call's arguments. Positional indexes start at 0.
pub enum Cond {
    /// Argument `i` exists and is not fixed in the source.
    ArgDynamic(usize),
    /// At least one argument is not fixed in the source.
    AnyArgDynamic,
    /// Argument `i` is a string assembled at runtime (interpolation,
    /// concatenation, `%`, `.format`, `String.format`).
    ArgBuilt(usize),
    /// Argument `i` is a URL whose host comes from a runtime value:
    /// `f"https://{host}/x"`, `"http://" + host`.
    ArgHostDynamic(usize),
    /// Argument `i` is a string literal whose content satisfies the test.
    ArgStr(usize, fn(&str) -> bool),
    /// Argument `i` is SQL assembled at runtime: built, and its leading
    /// literal text starts with an SQL keyword (`"SELECT ... " + id`).
    ArgSql(usize),
    /// Argument `i` is missing or not one of these node kinds.
    ArgNotKind(usize, &'static [&'static str]),
    /// Argument `i` has exactly this source text, e.g. `false`.
    ArgText(usize, &'static str),
    /// A named argument has exactly this source text, e.g. `shell` = `True`.
    Kwarg(&'static str, &'static str),
    /// Some argument's code (spaces and string contents removed) contains
    /// one of these. Callback arguments are skipped: a closure that reads
    /// request data does not pass it to the sink.
    Mentions(&'static [&'static str]),
    /// The negation of `Mentions`.
    NotMentions(&'static [&'static str]),
    /// Some argument's raw text (spaces removed), callbacks and string
    /// contents included, contains one of these: `csrf(c -> c.disable())`,
    /// `options={"verify_signature": False}`.
    Contains(&'static [&'static str]),
    /// The enclosing class (or the whole file, outside any class) contains
    /// none of these texts. Used for "created but never hardened".
    ScopeLacks(&'static [&'static str]),
}

/// Callees plus the conditions (all must hold) that make a call a finding.
///
/// Callee patterns: `subprocess.run` matches exactly (after aliases are
/// resolved), `*.execute` matches any receiver, `requests.*` matches any
/// member, `*` matches every call. Constructors are written `new Name`.
/// A pattern starting with `!` excludes callees: `["*.run", "!asyncio.run"]`.
pub struct Sink {
    pub callees: &'static [&'static str],
    pub when: &'static [Cond],
}

pub struct CallRule {
    pub id: &'static str,
    pub language: Language,
    pub severity: Severity,
    pub cwe: u32,
    pub message: &'static str,
    pub sinks: &'static [Sink],
}

impl Rule for CallRule {
    fn id(&self) -> &'static str {
        self.id
    }
    fn severity(&self) -> Severity {
        self.severity
    }
    fn cwe(&self) -> Option<u32> {
        Some(self.cwe)
    }
    fn language(&self) -> Language {
        self.language
    }
    fn check(&self, ctx: &FileContext<'_>) -> Vec<Finding> {
        matching_calls(ctx, self.sinks)
            .map(|call| ctx.finding(self, call.node, self.message))
            .collect()
    }
}

/// A `CallRule` that also flags nodes for which `nodes` returns true.
pub struct NodeRule {
    pub id: &'static str,
    pub language: Language,
    pub severity: Severity,
    pub cwe: u32,
    pub message: &'static str,
    pub sinks: &'static [Sink],
    pub nodes: fn(&FileContext<'_>, Node<'_>) -> bool,
}

impl Rule for NodeRule {
    fn id(&self) -> &'static str {
        self.id
    }
    fn severity(&self) -> Severity {
        self.severity
    }
    fn cwe(&self) -> Option<u32> {
        Some(self.cwe)
    }
    fn language(&self) -> Language {
        self.language
    }
    fn check(&self, ctx: &FileContext<'_>) -> Vec<Finding> {
        let mut out: Vec<Finding> = matching_calls(ctx, self.sinks)
            .map(|call| ctx.finding(self, call.node, self.message))
            .collect();
        ctx.walk(|node| {
            if (self.nodes)(ctx, node) {
                out.push(ctx.finding(self, node, self.message));
            }
        });
        out
    }
}

/// Calls in the file that match any of `sinks`. Shared with hand-written
/// rules that combine call sinks with other checks.
pub fn matching_calls<'c, 'a>(
    ctx: &'c FileContext<'a>,
    sinks: &'static [Sink],
) -> impl Iterator<Item = &'c Call<'a>> {
    ctx.calls()
        .iter()
        .filter(move |call| sinks.iter().any(|s| s.matches(call, ctx)))
}

impl Sink {
    fn matches(&self, call: &Call<'_>, ctx: &FileContext<'_>) -> bool {
        let (excluded, included): (Vec<&str>, Vec<&str>) =
            self.callees.iter().partition(|p| p.starts_with('!'));
        included.iter().any(|p| callee_matches(p, &call.callee))
            && !excluded
                .iter()
                .any(|p| callee_matches(&p[1..], &call.callee))
            && self.when.iter().all(|c| c.holds(call, ctx))
    }
}

fn callee_matches(pattern: &str, callee: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return callee.len() > suffix.len() && callee.ends_with(suffix);
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return callee.len() > prefix.len() && callee.starts_with(prefix);
    }
    callee == pattern
}

/// DES/3DES, RC2/RC4, Blowfish and ECB mode, by cipher name (any case).
/// A bare `AES` is ECB in Java's default provider.
pub fn weak_cipher_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    // "RSA/ECB/OAEP..." is the standard RSA transform; ECB means nothing there.
    if n.starts_with("rsa") {
        return false;
    }
    n == "aes"
        || n == "bf"
        || n.starts_with("bf-")
        || ["des", "rc2", "rc4", "ecb", "blowfish", "arcfour"]
            .iter()
            .any(|w| n.contains(w))
}

/// A shell program, by path or name: `/bin/sh`, `bash`, `cmd.exe`.
pub fn is_shell(program: &str) -> bool {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    matches!(
        name.to_ascii_lowercase().as_str(),
        "sh" | "bash" | "zsh" | "ksh" | "dash" | "cmd" | "cmd.exe" | "powershell" | "pwsh"
    )
}

/// MD5, SHA-1 and older digests, by algorithm name (any case).
pub fn weak_hash_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "md2" | "md4" | "md5" | "sha" | "sha1" | "sha-1"
    )
}

impl Cond {
    fn holds(&self, call: &Call<'_>, ctx: &FileContext<'_>) -> bool {
        let arg = |i: usize| call.args.get(i).map(|n| ctx.classify(*n));
        match self {
            Cond::ArgDynamic(i) => arg(*i).is_some_and(|a| !a.is_static()),
            Cond::AnyArgDynamic => call.args.iter().any(|n| !ctx.classify(*n).is_static()),
            Cond::ArgBuilt(i) => matches!(arg(*i), Some(StrExpr::Built { .. })),
            Cond::ArgHostDynamic(i) => match arg(*i) {
                Some(StrExpr::Built { prefix }) => host_is_dynamic(&prefix),
                _ => false,
            },
            Cond::ArgStr(i, test) => match arg(*i) {
                Some(StrExpr::Literal(s)) => test(&s),
                _ => false,
            },
            Cond::ArgSql(i) => match arg(*i) {
                Some(StrExpr::Built { prefix }) => starts_with_sql(&prefix),
                _ => false,
            },
            Cond::ArgNotKind(i, kinds) => {
                call.args.get(*i).is_none_or(|n| !kinds.contains(&n.kind()))
            }
            Cond::ArgText(i, value) => call.args.get(*i).is_some_and(|n| ctx.text(*n) == *value),
            Cond::Kwarg(name, value) => call
                .kwargs
                .iter()
                .any(|(k, v)| k == name && ctx.text(*v) == *value),
            Cond::Mentions(needles) => search(call, ctx, needles, Search::Code),
            Cond::NotMentions(needles) => !search(call, ctx, needles, Search::Code),
            Cond::Contains(needles) => search(call, ctx, needles, Search::Raw),
            Cond::ScopeLacks(needles) => {
                let scope = enclosing_class(call.node).unwrap_or(ctx.tree.root_node());
                let text = ctx.text(scope);
                !needles.iter().any(|n| text.contains(n))
            }
        }
    }
}

/// Statement keywords that open an SQL (or JPQL/HQL) query.
const SQL_KEYWORDS: &[&str] = &[
    "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "REPLACE", "WITH", "FROM", "CREATE",
    "DROP", "ALTER", "TRUNCATE", "GRANT", "SET", "SHOW", "CALL", "EXEC", "EXECUTE", "DECLARE",
];

fn starts_with_sql(prefix: &str) -> bool {
    let text = prefix
        .trim_start_matches(|c: char| c.is_whitespace() || c == '(')
        .to_ascii_uppercase();
    SQL_KEYWORDS.iter().any(|k| {
        text.strip_prefix(k)
            .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// True when the literal text before the first dynamic part is a bare
/// scheme, so the host is decided at runtime.
fn host_is_dynamic(prefix: &str) -> bool {
    prefix
        .find("://")
        .is_some_and(|i| prefix[i + 3..].is_empty())
}

/// Function literals across the supported grammars.
const FUNCTION_KINDS: &[&str] = &[
    "arrow_function",
    "function_expression",
    "function",
    "func_literal",
    "lambda",
    "lambda_expression",
];

fn enclosing_class(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(n) = current {
        if n.kind() == "class_body" {
            return Some(n);
        }
        current = n.parent();
    }
    None
}

#[derive(Clone, Copy, PartialEq)]
enum Search {
    /// Code only: skip callbacks and the contents of string literals.
    Code,
    /// Everything the argument's source text contains.
    Raw,
}

fn search(call: &Call<'_>, ctx: &FileContext<'_>, needles: &[&str], mode: Search) -> bool {
    let render = |n: Node<'_>| match mode {
        Search::Code => code_text(n, ctx.source),
        Search::Raw => ctx.text(n).split_whitespace().collect(),
    };
    let positional = call
        .args
        .iter()
        .filter(|n| mode == Search::Raw || !FUNCTION_KINDS.contains(&n.kind()))
        .map(|n| render(*n));
    let named = call
        .kwargs
        .iter()
        .map(|(k, v)| format!("{k}={}", render(*v)));
    positional
        .chain(named)
        .any(|h| needles.iter().any(|n| h.contains(n)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callee_patterns() {
        assert!(callee_matches("os.system", "os.system"));
        assert!(!callee_matches("os.system", "x.os.system"));
        assert!(callee_matches("*.execute", "cursor.execute"));
        assert!(!callee_matches("*.execute", ".execute"));
        assert!(!callee_matches("*.execute", "execute"));
        assert!(callee_matches("*", "anything"));
        assert!(callee_matches("requests.*", "requests.get"));
        assert!(!callee_matches("requests.*", "requests."));
        assert!(!callee_matches("requests.*", "grequests.get"));
    }

    #[test]
    fn sql_keywords_open_a_query() {
        assert!(starts_with_sql("SELECT * FROM t WHERE id = "));
        assert!(starts_with_sql("  (select id"));
        assert!(starts_with_sql("SET statement_timeout = "));
        assert!(!starts_with_sql("user:"));
        assert!(!starts_with_sql("settings/"));
        assert!(!starts_with_sql(""));
    }

    #[test]
    fn cipher_names() {
        assert!(weak_cipher_name("DES/CBC/PKCS5Padding"));
        assert!(weak_cipher_name("AES/ECB/PKCS5Padding"));
        assert!(weak_cipher_name("AES"));
        assert!(weak_cipher_name("aes-128-ecb"));
        assert!(!weak_cipher_name("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"));
        assert!(!weak_cipher_name("AES/GCM/NoPadding"));
    }

    #[test]
    fn host_dynamic_only_after_bare_scheme() {
        assert!(host_is_dynamic("https://"));
        assert!(!host_is_dynamic("https://api.example.com/"));
        assert!(!host_is_dynamic(""));
        assert!(!host_is_dynamic("/static/"));
    }
}
