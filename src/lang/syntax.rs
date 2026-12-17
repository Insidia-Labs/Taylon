//! Language-neutral views of syntax that rules match on.
//!
//! Each language module turns its own tree-sitter nodes into these shapes,
//! so most rules can be written once as data (see `rules::call`).

use std::collections::HashMap;

use tree_sitter::Node;

/// How deep the recursive helpers (dotted names, string classification)
/// go before giving up. Generated code can nest tens of thousands of
/// levels; unbounded recursion would overflow a worker thread's stack.
pub const MAX_DEPTH: usize = 64;

/// Local name -> fully qualified name, from imports and `require` calls.
/// For example `sp -> subprocess` or `exec -> child_process.exec`.
pub type Aliases = HashMap<String, String>;

/// One call or constructor invocation, normalised across languages.
#[derive(Debug)]
pub struct Call<'t> {
    pub node: Node<'t>,
    /// Dotted callee with import aliases resolved, e.g. `subprocess.run`,
    /// `Runtime.getRuntime().exec`. Constructors are prefixed with `new `.
    pub callee: String,
    /// Positional arguments, in order.
    pub args: Vec<Node<'t>>,
    /// Named arguments: Python keyword arguments, and the properties of
    /// JS object-literal arguments (`{ shell: true }`).
    pub kwargs: Vec<(String, Node<'t>)>,
}

/// What a string-valued expression is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrExpr {
    /// A string with no dynamic parts; holds its content.
    Literal(String),
    /// A string assembled at runtime from literal and dynamic parts
    /// (interpolation, `+`, `%`, `.format`, `String.format`). Holds the
    /// literal text before the first dynamic part.
    Built { prefix: String },
    /// A non-string constant: number, boolean, null.
    Constant,
    /// Anything else: a variable, call result, ...
    Other,
}

impl StrExpr {
    /// True when the value is fixed in the source.
    pub fn is_static(&self) -> bool {
        matches!(self, StrExpr::Literal(_) | StrExpr::Constant)
    }

    /// The result of `self + other` where `+` may be string concatenation.
    /// Static parts fold together; a string next to anything dynamic makes
    /// the result `Built`; with no string part at all it stays `Other`.
    pub fn concat(self, other: StrExpr) -> StrExpr {
        use StrExpr::*;
        match (self, other) {
            (Literal(a), Literal(b)) => Literal(a + &b),
            // A number's digits do not matter to any rule; keep it static.
            (Literal(a), Constant) | (Constant, Literal(a)) => Literal(a),
            (Constant, Constant) => Constant,
            (Literal(a), Built { prefix }) => Built {
                prefix: a + &prefix,
            },
            (Literal(a), Other) => Built { prefix: a },
            (Built { prefix }, _) => Built { prefix },
            (Constant | Other, Literal(_) | Built { .. }) => Built {
                prefix: String::new(),
            },
            (Constant | Other, Constant | Other) => Other,
        }
    }

    /// A format string (`"..%s.."`, `"..{}.."`) applied to dynamic values.
    /// Returns `Built` with the text before the first `marker`.
    pub fn formatted(template: &str, marker: char) -> StrExpr {
        let prefix = template.split(marker).next().unwrap_or("").to_string();
        StrExpr::Built { prefix }
    }
}

/// Text of a node, or "" if the byte range is not valid UTF-8.
pub fn text<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

/// Named children of `node`, skipping comments.
pub fn named_children<'t>(node: Node<'t>) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment"))
        .collect()
}

/// Resolve a bare identifier through `aliases`.
pub fn resolve(name: &str, aliases: &Aliases) -> String {
    match aliases.get(name) {
        Some(full) => full.clone(),
        None => name.to_string(),
    }
}

/// Read a string node: append children whose kind is in `content`, and stop
/// at the first child of kind `dynamic` (an interpolation), returning
/// `Built` with what was read so far.
pub fn string_parts(node: Node<'_>, source: &str, content: &[&str], dynamic: &str) -> StrExpr {
    let mut out = String::new();
    for child in named_children(node) {
        if child.kind() == dynamic {
            return StrExpr::Built { prefix: out };
        }
        if content.contains(&child.kind()) {
            out.push_str(text(child, source));
        }
    }
    StrExpr::Literal(out)
}

/// Fold the children of a `+` node: `left + right`.
pub fn plus(node: Node<'_>, classify: impl Fn(Node<'_>) -> StrExpr) -> StrExpr {
    match (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) {
        (Some(l), Some(r)) => classify(l).concat(classify(r)),
        _ => StrExpr::Other,
    }
}

/// The operator token of a binary expression, e.g. `+` or `%`.
pub fn operator<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.child_by_field_name("operator")
        .map(|op| text(op, source))
        .unwrap_or("")
}

/// Leaf kinds that hold the characters inside a string literal.
const STRING_CONTENT_LEAVES: &[&str] = &[
    "string_content",
    "string_fragment",
    "multiline_string_fragment",
    "escape_sequence",
    "interpreted_string_literal_content",
    "raw_string_literal_content",
];

/// The code of `node` with whitespace, comments and the contents of string
/// literals removed. Interpolated expressions are kept, so `f"{req.x}"`
/// still reads as code that mentions `req.x`, while `"req.x"` does not.
pub fn code_text(node: Node<'_>, source: &str) -> String {
    let mut out = String::new();
    walk(node, |n| {
        if n.child_count() == 0
            && !STRING_CONTENT_LEAVES.contains(&n.kind())
            && !n.kind().contains("comment")
        {
            out.push_str(text(n, source));
        }
    });
    out
}

/// Depth-first walk over every node below and including `root`.
pub fn walk<'t>(root: Node<'t>, mut visit: impl FnMut(Node<'t>)) {
    let mut cursor = root.walk();
    loop {
        visit(cursor.node());
        if cursor.goto_first_child() || cursor.goto_next_sibling() {
            continue;
        }
        loop {
            if !cursor.goto_parent() || cursor.node() == root {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
        }
    }
}
