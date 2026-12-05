//! Python rules.

use super::Rule;
use super::call::{CallRule, Cond::*, Sink};
use crate::enums::{Language, Severity};

pub(super) fn rules() -> Vec<&'static dyn Rule> {
    CALL_RULES.iter().map(|r| r as &dyn Rule).collect()
}

const PY: Language = Language::Python;

static CALL_RULES: &[CallRule] = &[CallRule {
    id: "py/no-eval",
    language: PY,
    severity: Severity::High,
    cwe: 95,
    message: "eval() called on a non-literal value; this can execute attacker-controlled code",
    sinks: &[Sink {
        callees: &["eval"],
        when: &[ArgDynamic(0)],
    }],
}];
