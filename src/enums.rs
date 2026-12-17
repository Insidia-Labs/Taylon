//! Shared enums used across Taylon.
//!
//! Behaviour tied to a specific module stays with that module (for example,
//! `Language`'s extension map and grammar handles live in `lang`).

use clap::ValueEnum;
use serde::Serialize;

/// How serious a finding is. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Source languages Taylon can parse.
///
/// `TypeScript` and `Tsx` need their own grammars, but share the
/// `JavaScript` rules: see `Language::family`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Java,
    Go,
}

/// Report output format.
#[derive(Clone, ValueEnum)]
pub enum Format {
    Terminal,
    Json,
}
