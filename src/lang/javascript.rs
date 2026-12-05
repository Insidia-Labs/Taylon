//! JavaScript / TypeScript syntax adapter (one adapter for all three
//! grammars: their node kinds agree on everything used here).

use tree_sitter::Node;

use super::syntax::{
    Aliases, Call, MAX_DEPTH, StrExpr, named_children, operator, plus, resolve, string_parts, text,
    walk,
};

const STRING_CONTENT: &[&str] = &["string_fragment", "escape_sequence"];

/// `const x = require('m')`, `const { a, b: c } = require('m')`,
/// `import x from 'm'`, `import * as x from 'm'`, `import { a as c } from 'm'`.
pub fn aliases(root: Node<'_>, source: &str) -> Aliases {
    let mut map = Aliases::new();
    walk(root, |node| match node.kind() {
        "variable_declarator" => required(node, source, &mut map),
        "import_statement" => imported(node, source, &mut map),
        _ => {}
    });
    map
}

fn required(decl: Node<'_>, source: &str, map: &mut Aliases) {
    let (Some(name), Some(value)) = (
        decl.child_by_field_name("name"),
        decl.child_by_field_name("value"),
    ) else {
        return;
    };
    let value = unwrap_promisify(value, source);
    let module = match value.kind() {
        "call_expression" => require_target(value, source),
        // `require('m').member`
        "member_expression" => value.child_by_field_name("object").and_then(|o| {
            let prop = text(value.child_by_field_name("property")?, source);
            Some(format!("{}.{prop}", require_target(o, source)?))
        }),
        _ => None,
    };
    if let Some(module) = module {
        bind_pattern(name, &module, source, map);
    }
}

/// `util.promisify(x)` and `promisify(x)` -> `x`: the promisified function
/// runs the same code.
fn unwrap_promisify<'t>(value: Node<'t>, source: &str) -> Node<'t> {
    let is_promisify = value.kind() == "call_expression"
        && value
            .child_by_field_name("function")
            .is_some_and(|f| text(f, source).ends_with("promisify"));
    let first_arg = value
        .child_by_field_name("arguments")
        .and_then(|a| named_children(a).first().copied());
    match first_arg {
        Some(arg) if is_promisify => arg,
        _ => value,
    }
}

/// Bind `name` (an identifier or a destructuring pattern) to `module`.
fn bind_pattern(name: Node<'_>, module: &str, source: &str, map: &mut Aliases) {
    if name.kind() == "identifier" {
        map.insert(text(name, source).to_string(), module.to_string());
        return;
    }
    if name.kind() != "object_pattern" {
        return;
    }
    for part in named_children(name) {
        match part.kind() {
            "shorthand_property_identifier_pattern" => {
                let n = text(part, source);
                map.insert(n.to_string(), format!("{module}.{n}"));
            }
            "pair_pattern" => {
                if let (Some(k), Some(v)) = (
                    part.child_by_field_name("key"),
                    part.child_by_field_name("value"),
                ) {
                    let full = format!("{module}.{}", text(k, source));
                    map.insert(text(v, source).to_string(), full);
                }
            }
            _ => {}
        }
    }
}

fn imported(stmt: Node<'_>, source: &str, map: &mut Aliases) {
    let Some(module) = stmt
        .child_by_field_name("source")
        .map(|s| module_name(literal(s, source)))
    else {
        return;
    };
    let Some(clause) = named_children(stmt)
        .into_iter()
        .find(|c| c.kind() == "import_clause")
    else {
        return;
    };
    for part in named_children(clause) {
        match part.kind() {
            "identifier" => {
                map.insert(text(part, source).to_string(), module.clone());
            }
            "namespace_import" => {
                if let Some(id) = named_children(part).first() {
                    map.insert(text(*id, source).to_string(), module.clone());
                }
            }
            "named_imports" => named_imports(part, &module, source, map),
            _ => {}
        }
    }
}

fn named_imports(list: Node<'_>, module: &str, source: &str, map: &mut Aliases) {
    for spec in named_children(list) {
        let Some(name) = spec.child_by_field_name("name") else {
            continue;
        };
        let local = spec.child_by_field_name("alias").unwrap_or(name);
        map.insert(
            text(local, source).to_string(),
            format!("{module}.{}", text(name, source)),
        );
    }
}

/// `require('m')` -> `m`.
fn require_target(call: Node<'_>, source: &str) -> Option<String> {
    let func = call.child_by_field_name("function")?;
    if call.kind() != "call_expression" || text(func, source) != "require" {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let first = *named_children(args).first()?;
    (first.kind() == "string").then(|| module_name(literal(first, source)))
}

/// `node:child_process` and `child_process` are the same module.
fn module_name(spec: String) -> String {
    match spec.strip_prefix("node:") {
        Some(rest) => rest.to_string(),
        None => spec,
    }
}

/// Content of a plain string literal, or "" for anything else.
fn literal(node: Node<'_>, source: &str) -> String {
    match classify(node, source) {
        StrExpr::Literal(s) => s,
        _ => String::new(),
    }
}

pub fn call<'t>(node: Node<'t>, source: &str, aliases: &Aliases) -> Option<Call<'t>> {
    let (callee, arguments) = match node.kind() {
        "call_expression" => (
            dotted(node.child_by_field_name("function")?, source, aliases),
            node.child_by_field_name("arguments"),
        ),
        "new_expression" => (
            format!(
                "new {}",
                dotted(node.child_by_field_name("constructor")?, source, aliases)
            ),
            node.child_by_field_name("arguments"),
        ),
        _ => return None,
    };
    let mut args = Vec::new();
    let mut kwargs = Vec::new();
    // A tagged template (`sql\`...\``) has a template string, not arguments.
    for arg in arguments
        .filter(|a| a.kind() == "arguments")
        .map(named_children)
        .unwrap_or_default()
    {
        if arg.kind() == "object" {
            kwargs.extend(properties(arg, source));
        }
        args.push(arg);
    }
    Some(Call {
        node,
        callee,
        args,
        kwargs,
    })
}

/// `key: value` pairs of an object literal.
pub fn properties<'t>(object: Node<'t>, source: &str) -> Vec<(String, Node<'t>)> {
    named_children(object)
        .into_iter()
        .filter(|p| p.kind() == "pair")
        .filter_map(|p| {
            let key = p.child_by_field_name("key")?;
            let name = match key.kind() {
                "string" => literal(key, source),
                _ => text(key, source).to_string(),
            };
            Some((name, p.child_by_field_name("value")?))
        })
        .collect()
}

/// `a.b.c` with the first segment resolved through imports, and
/// `require('m')` read as `m`.
pub fn dotted(node: Node<'_>, source: &str, aliases: &Aliases) -> String {
    dotted_at(node, source, aliases, 0)
}

fn dotted_at(node: Node<'_>, source: &str, aliases: &Aliases, depth: usize) -> String {
    if depth > MAX_DEPTH {
        return "?".into();
    }
    let recurse = |n: Node<'_>| dotted_at(n, source, aliases, depth + 1);
    match node.kind() {
        "identifier" => resolve(text(node, source), aliases),
        "this" => "this".into(),
        "member_expression" => match (
            node.child_by_field_name("object"),
            node.child_by_field_name("property"),
        ) {
            (Some(o), Some(p)) => format!("{}.{}", recurse(o), text(p, source)),
            _ => "?".into(),
        },
        "call_expression" => match require_target(node, source) {
            Some(module) => module,
            None => match node.child_by_field_name("function") {
                Some(f) => format!("{}()", recurse(f)),
                None => "?".into(),
            },
        },
        "parenthesized_expression" | "await_expression" | "non_null_expression" => {
            match named_children(node).first() {
                Some(inner) => recurse(*inner),
                None => "?".into(),
            }
        }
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
        "string" => string_parts(node, source, STRING_CONTENT, ""),
        "template_string" => string_parts(node, source, STRING_CONTENT, "template_substitution"),
        "binary_expression" if operator(node, source) == "+" => plus(node, recurse),
        // Parentheses and TypeScript wrappers (`x as T`, `x!`,
        // `x satisfies T`) keep the value of the inner expression.
        "parenthesized_expression"
        | "as_expression"
        | "non_null_expression"
        | "satisfies_expression" => match named_children(node).first() {
            Some(inner) => recurse(*inner),
            None => StrExpr::Other,
        },
        "number" | "true" | "false" | "null" | "undefined" => StrExpr::Constant,
        _ => StrExpr::Other,
    }
}
