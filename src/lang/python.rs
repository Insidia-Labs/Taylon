//! Python syntax adapter.

use tree_sitter::Node;

use super::syntax::{
    Aliases, Call, MAX_DEPTH, StrExpr, named_children, operator, plus, resolve, string_parts, text,
    walk,
};

/// `import a.b as x` and `from a import b as x`.
pub fn aliases(root: Node<'_>, source: &str) -> Aliases {
    let mut map = Aliases::new();
    walk(root, |node| {
        let module = match node.kind() {
            "import_statement" => None,
            "import_from_statement" => match node.child_by_field_name("module_name") {
                Some(m) => Some(text(m, source)),
                None => return,
            },
            _ => return,
        };
        let mut cursor = node.walk();
        for name in node.children_by_field_name("name", &mut cursor) {
            if let Some((local, target)) = imported(name, source) {
                let full = match module {
                    Some(m) => format!("{m}.{target}"),
                    None => target.to_string(),
                };
                map.insert(local.to_string(), full);
            }
        }
    });
    map
}

/// (local name, imported name) for one imported item.
fn imported<'s>(name: Node<'_>, source: &'s str) -> Option<(&'s str, &'s str)> {
    match name.kind() {
        "aliased_import" => {
            let target = text(name.child_by_field_name("name")?, source);
            Some((text(name.child_by_field_name("alias")?, source), target))
        }
        "dotted_name" => {
            let t = text(name, source);
            // `import os.path` binds `os`, which needs no alias.
            (!t.contains('.')).then_some((t, t))
        }
        _ => None,
    }
}

pub fn call<'t>(node: Node<'t>, source: &str, aliases: &Aliases) -> Option<Call<'t>> {
    if node.kind() != "call" {
        return None;
    }
    let callee = dotted(node.child_by_field_name("function")?, source, aliases);
    let arguments = node.child_by_field_name("arguments")?;
    let (args, kwargs) = if arguments.kind() == "argument_list" {
        split_arguments(arguments, source)
    } else {
        // `f(x for x in y)`: a generator expression is the only argument.
        (vec![arguments], Vec::new())
    };
    Some(Call {
        node,
        callee,
        args,
        kwargs,
    })
}

type Arguments<'t> = (Vec<Node<'t>>, Vec<(String, Node<'t>)>);

/// Positional and keyword arguments of an `argument_list`.
fn split_arguments<'t>(list: Node<'t>, source: &str) -> Arguments<'t> {
    let mut args = Vec::new();
    let mut kwargs = Vec::new();
    for arg in named_children(list) {
        match arg.kind() {
            "keyword_argument" => {
                if let (Some(k), Some(v)) = (
                    arg.child_by_field_name("name"),
                    arg.child_by_field_name("value"),
                ) {
                    kwargs.push((text(k, source).to_string(), v));
                }
            }
            "dictionary_splat" => {}
            _ => args.push(arg),
        }
    }
    (args, kwargs)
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
        "attribute" => match (
            node.child_by_field_name("object"),
            node.child_by_field_name("attribute"),
        ) {
            (Some(o), Some(a)) => format!("{}.{}", recurse(o), text(a, source)),
            _ => "?".into(),
        },
        "call" => match node.child_by_field_name("function") {
            Some(f) => format!("{}()", recurse(f)),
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
        "string" => string_parts(
            node,
            source,
            &["string_content", "escape_sequence"],
            "interpolation",
        ),
        "concatenated_string" => named_children(node)
            .into_iter()
            .map(recurse)
            .reduce(StrExpr::concat)
            .unwrap_or(StrExpr::Other),
        "binary_operator" => match operator(node, source) {
            "+" => plus(node, recurse),
            "%" => percent(node, source, depth),
            _ => StrExpr::Other,
        },
        "call" => format_call(node, source, depth),
        "parenthesized_expression" => match named_children(node).first() {
            Some(inner) => recurse(*inner),
            None => StrExpr::Other,
        },
        "integer" | "float" | "true" | "false" | "none" => StrExpr::Constant,
        _ => StrExpr::Other,
    }
}

/// `"..%s.." % value`
fn percent(node: Node<'_>, source: &str, depth: usize) -> StrExpr {
    let (Some(l), Some(r)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return StrExpr::Other;
    };
    match classify_at(l, source, depth + 1) {
        StrExpr::Literal(t) if !classify_at(r, source, depth + 1).is_static() => {
            StrExpr::formatted(&t, '%')
        }
        lit @ StrExpr::Literal(_) => lit,
        _ => StrExpr::Other,
    }
}

/// `"..{}..".format(value)`
fn format_call(node: Node<'_>, source: &str, depth: usize) -> StrExpr {
    let Some(func) = node.child_by_field_name("function") else {
        return StrExpr::Other;
    };
    if func.kind() != "attribute"
        || func
            .child_by_field_name("attribute")
            .is_none_or(|a| text(a, source) != "format")
    {
        return StrExpr::Other;
    }
    match func
        .child_by_field_name("object")
        .map(|o| classify_at(o, source, depth + 1))
    {
        Some(StrExpr::Literal(t)) => StrExpr::formatted(&t, '{'),
        _ => StrExpr::Other,
    }
}
