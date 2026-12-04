//! Python rules.

use super::{FileContext, Rule, walk};
use crate::finding::{Finding, Severity};
use crate::lang::Language;

pub(super) fn rules() -> Vec<Box<dyn Rule>> {
    vec![Box::new(NoEval)]
}

/// `eval(...)` on anything other than a plain string literal.
struct NoEval;

impl Rule for NoEval {
    fn id(&self) -> &'static str {
        "py/no-eval"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<u32> {
        Some(95)
    }
    fn description(&self) -> &'static str {
        "eval() executes arbitrary code; use ast.literal_eval or a parser instead"
    }
    fn language(&self) -> Language {
        Language::Python
    }

    fn check(&self, ctx: &FileContext<'_>) -> Vec<Finding> {
        let mut out = Vec::new();
        walk(ctx.tree, |node| {
            if node.kind() != "call" {
                return;
            }
            let Some(func) = node.child_by_field_name("function") else {
                return;
            };
            if func.kind() != "identifier" || ctx.text(func) != "eval" {
                return;
            }
            if first_arg_is_plain_string(node) {
                return;
            }
            out.push(ctx.finding(
                self,
                node,
                "eval() called on a non-literal value; this can execute attacker-controlled code",
            ));
        });
        out
    }
}

/// True when the call's first argument is a string with no interpolation.
fn first_arg_is_plain_string(call: tree_sitter::Node<'_>) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(first) = args.named_children(&mut cursor).next() else {
        return false;
    };
    if first.kind() != "string" {
        return false;
    }
    let mut c = first.walk();
    !first
        .named_children(&mut c)
        .any(|child| child.kind() == "interpolation")
}
