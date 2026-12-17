//! Go syntax adapter.
//!
//! Imported packages resolve to their full import path, so `exec.Command`
//! after `import "os/exec"` becomes `os/exec.Command`, and `rand.Intn`
//! reads differently for `math/rand` and `crypto/rand`.

use tree_sitter::Node;

use super::syntax::{
    Aliases, Call, MAX_DEPTH, StrExpr, named_children, operator, plus, resolve, string_parts, text,
    walk,
};

/// `import "os/exec"` and `import x "os/exec"`. Blank (`_`) and dot
/// imports bind no name.
pub fn aliases(root: Node<'_>, source: &str) -> Aliases {
    let mut map = Aliases::new();
    walk(root, |node| {
        if node.kind() != "import_spec" {
            return;
        }
        let Some(path) = node
            .child_by_field_name("path")
            .map(|p| classify(p, source))
        else {
            return;
        };
        let StrExpr::Literal(path) = path else {
            return;
        };
        let local = match node.child_by_field_name("name") {
            Some(n) if n.kind() == "package_identifier" => text(n, source).to_string(),
            Some(_) => return,
            None => package_name(&path).to_string(),
        };
        map.insert(local, path);
    });
    map
}

/// The name a package is used by when imported without one: its last path
/// segment, skipping a major-version suffix. `math/rand/v2` -> `rand`,
/// `gopkg.in/yaml.v3` -> `yaml`.
fn package_name(path: &str) -> &str {
    let mut segments = path.rsplit('/');
    let last = segments.next().unwrap_or(path);
    let is_version = |s: &str| {
        s.strip_prefix('v')
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    };
    let name = match segments.next() {
        Some(prev) if is_version(last) => prev,
        _ => last,
    };
    match name.rsplit_once('.') {
        Some((base, version)) if is_version(version) => base,
        _ => name,
    }
}

pub fn call<'t>(node: Node<'t>, source: &str, aliases: &Aliases) -> Option<Call<'t>> {
    if node.kind() != "call_expression" {
        return None;
    }
    let callee = dotted(node.child_by_field_name("function")?, source, aliases);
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

/// `a.b.c` with the first segment resolved through imports.
fn dotted(node: Node<'_>, source: &str, aliases: &Aliases) -> String {
    dotted_at(node, source, aliases, 0)
}

fn dotted_at(node: Node<'_>, source: &str, aliases: &Aliases, depth: usize) -> String {
    if depth > MAX_DEPTH {
        return "?".into();
    }
    let recurse = |n: Node<'_>| dotted_at(n, source, aliases, depth + 1);
    match node.kind() {
        "identifier" => resolve(text(node, source), aliases),
        "selector_expression" => match (
            node.child_by_field_name("operand"),
            node.child_by_field_name("field"),
        ) {
            (Some(o), Some(f)) => format!("{}.{}", recurse(o), text(f, source)),
            _ => "?".into(),
        },
        "call_expression" => match node.child_by_field_name("function") {
            Some(f) => format!("{}()", recurse(f)),
            None => "?".into(),
        },
        "parenthesized_expression" => match named_children(node).first() {
            Some(inner) => recurse(*inner),
            None => "?".into(),
        },
        _ => "?".into(),
    }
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
        "interpreted_string_literal" => string_parts(
            node,
            source,
            &["interpreted_string_literal_content", "escape_sequence"],
            "",
        ),
        "raw_string_literal" => string_parts(node, source, &["raw_string_literal_content"], ""),
        "binary_expression" if operator(node, source) == "+" => plus(node, recurse),
        "call_expression" => sprintf(node, source, depth),
        // A single value on the right of `=`/`:=`, an element of a
        // composite literal, or a value in parentheses.
        "expression_list" | "literal_element" | "parenthesized_expression" => {
            match named_children(node).as_slice() {
                [inner] => recurse(*inner),
                _ => StrExpr::Other,
            }
        }
        "int_literal" | "float_literal" | "imaginary_literal" | "rune_literal" | "true"
        | "false" | "nil" | "iota" => StrExpr::Constant,
        _ => StrExpr::Other,
    }
}

/// `fmt.Sprintf("..%s..", v)`.
fn sprintf(node: Node<'_>, source: &str, depth: usize) -> StrExpr {
    let is_sprintf = node
        .child_by_field_name("function")
        .is_some_and(|f| text(f, source) == "fmt.Sprintf");
    let args = node
        .child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default();
    let Some((template, values)) = args.split_first().filter(|_| is_sprintf) else {
        return StrExpr::Other;
    };
    match classify_at(*template, source, depth + 1) {
        StrExpr::Literal(t)
            if values
                .iter()
                .any(|v| !classify_at(*v, source, depth + 1).is_static()) =>
        {
            StrExpr::formatted(&t, '%')
        }
        lit @ StrExpr::Literal(_) => lit,
        _ => StrExpr::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names_skip_major_versions() {
        assert_eq!(package_name("os/exec"), "exec");
        assert_eq!(package_name("fmt"), "fmt");
        assert_eq!(package_name("math/rand/v2"), "rand");
        assert_eq!(package_name("gopkg.in/yaml.v3"), "yaml");
        assert_eq!(package_name("github.com/jackc/pgx/v5"), "pgx");
    }
}
