use std::io::{self, Write};

use colored::Colorize;

use crate::finding::Severity;
use crate::scan::ScanResult;

pub fn write(out: &mut impl Write, result: &ScanResult) -> io::Result<()> {
    for f in &result.findings {
        let sev = match f.severity {
            Severity::Critical => "critical".red().bold(),
            Severity::High => "high".red(),
            Severity::Medium => "medium".yellow(),
            Severity::Low => "low".blue(),
        };
        let cwe = f.cwe.map(|c| format!(" CWE-{c}")).unwrap_or_default();
        writeln!(
            out,
            "{}:{}:{} {} [{}{}] {}",
            f.path.display(),
            f.start.line,
            f.start.column,
            sev,
            f.rule_id.bold(),
            cwe,
            f.message
        )?;
        writeln!(out, "    {}", f.snippet.dimmed())?;
    }
    for e in &result.errors {
        writeln!(
            out,
            "{} {}: {}",
            "error".red().bold(),
            e.path.display(),
            e.message
        )?;
    }
    let n = result.findings.len();
    writeln!(
        out,
        "{} finding{} in {} file{} scanned",
        n,
        if n == 1 { "" } else { "s" },
        result.files_scanned,
        if result.files_scanned == 1 { "" } else { "s" },
    )
}
