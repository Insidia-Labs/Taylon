//! Java syntax adapter.
//!
//! Java has no import aliases. Instead, fully qualified names are shortened
//! to their class: `java.security.MessageDigest.getInstance` and
//! `MessageDigest.getInstance` both become the latter.

use tree_sitter::Node;

use super::syntax::{Call, MAX_DEPTH, StrExpr, named_children, operator, plus, string_parts, text};

const STRING_CONTENT: &[&str] = &[
    "string_fragment",
    "multiline_string_fragment",
    "escape_sequence",
];

pub fn call<'t>(node: Node<'t>, source: &str) -> Option<Call<'t>> {
    let callee = callee_at(node, source, 0)?;
    let args = node
        .child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default();
    Some(Call {
        node,
        callee,
        args,
        kwargs: Vec::new(),
    })
}

/// The callee of a method call (`Runtime.getRuntime().exec`) or
/// constructor (`new ProcessBuilder`).
fn callee_at(node: Node<'_>, source: &str, depth: usize) -> Option<String> {
    match node.kind() {
        "method_invocation" => {
            let name = text(node.child_by_field_name("name")?, source);
            Some(match node.child_by_field_name("object") {
                Some(o) => format!("{}.{name}", dotted_at(o, source, depth + 1)),
                None => name.to_string(),
            })
        }
        "object_creation_expression" => Some(format!(
            "new {}",
            type_name(node.child_by_field_name("type")?, source)
        )),
        _ => None,
    }
}

/// Receiver of a call as a dotted name, e.g. `Runtime.getRuntime()`.
fn dotted_at(node: Node<'_>, source: &str, depth: usize) -> String {
    if depth > MAX_DEPTH {
        return "?".into();
    }
    match node.kind() {
        "identifier" | "this" | "type_identifier" => text(node, source).to_string(),
        "field_access" => match (
            node.child_by_field_name("object"),
            node.child_by_field_name("field"),
        ) {
            (Some(o), Some(f)) => strip_package(&format!(
                "{}.{}",
                dotted_at(o, source, depth + 1),
                text(f, source)
            )),
            _ => "?".into(),
        },
        "method_invocation" | "object_creation_expression" => {
            match callee_at(node, source, depth) {
                Some(callee) => format!("{callee}()"),
                None => "?".into(),
            }
        }
        "parenthesized_expression" => match named_children(node).first() {
            Some(inner) => dotted_at(*inner, source, depth + 1),
            None => "?".into(),
        },
        _ => "?".into(),
    }
}

/// `java.io.ObjectInputStream` and `List<String>` -> the bare class name.
fn type_name(node: Node<'_>, source: &str) -> String {
    match node.kind() {
        "scoped_type_identifier" | "generic_type" => named_children(node)
            .into_iter()
            .rfind(|c| c.kind() != "type_arguments")
            .map(|c| type_name(c, source))
            .unwrap_or_else(|| "?".into()),
        _ => text(node, source).to_string(),
    }
}

/// Drop a leading package path: `java.security.MessageDigest` ->
/// `MessageDigest`. Only lowercase segments before the first capitalised
/// one are dropped, so `request.getSession` is left alone.
fn strip_package(name: &str) -> String {
    let segments: Vec<&str> = name.split('.').collect();
    let class = segments
        .iter()
        .position(|s| s.starts_with(|c: char| c.is_ascii_uppercase()));
    match class {
        Some(i) if i > 0 && segments[..i].iter().all(|s| is_package_segment(s)) => {
            segments[i..].join(".")
        }
        _ => name.to_string(),
    }
}

fn is_package_segment(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub fn classify(node: Node<'_>, source: &str) -> StrExpr {
    classify_at(node, source, 0)
}

fn classify_at(node: Node<'_>, source: &str, depth: usize) -> StrExpr {
    if depth > MAX_DEPTH {
        return StrExpr::Other;
    }
    let recurse = |n: Node<'_>| classify_at(n, source, depth + 1);
    match node.kind() {
        "string_literal" => string_parts(node, source, STRING_CONTENT, ""),
        "binary_expression" if operator(node, source) == "+" => plus(node, recurse),
        "method_invocation" => format_call(node, source, depth),
        "parenthesized_expression" => match named_children(node).first() {
            Some(inner) => recurse(*inner),
            None => StrExpr::Other,
        },
        "decimal_integer_literal"
        | "hex_integer_literal"
        | "decimal_floating_point_literal"
        | "character_literal"
        | "true"
        | "false"
        | "null_literal" => StrExpr::Constant,
        _ => StrExpr::Other,
    }
}

/// `String.format("..%s..", v)` and `"..%s..".formatted(v)`.
fn format_call(node: Node<'_>, source: &str, depth: usize) -> StrExpr {
    let (Some(name), Some(object)) = (
        node.child_by_field_name("name"),
        node.child_by_field_name("object"),
    ) else {
        return StrExpr::Other;
    };
    let args = node
        .child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default();
    let template = match (text(name, source), text(object, source)) {
        ("format", "String") => args.first().map(|a| classify_at(*a, source, depth + 1)),
        ("formatted", _) => Some(classify_at(object, source, depth + 1)),
        _ => None,
    };
    match template {
        Some(StrExpr::Literal(t)) => StrExpr::formatted(&t, '%'),
        _ => StrExpr::Other,
    }
}
