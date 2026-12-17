//! Fixture-driven rule tests.
//!
//! Every rule `<prefix>/<name>` has two fixtures, named after the rule:
//! `tests/fixtures/<language>/vulnerable/<name>.<ext>` and
//! `tests/fixtures/<language>/safe/<name>.<ext>`.
//!
//! In a vulnerable fixture, each line that must produce a finding carries a
//! comment `expect: <rule-id>` (several ids separated by commas). Scanning
//! it must produce exactly those (line, rule) pairs, no more and no fewer.
//! Scanning a safe fixture must produce nothing at all.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use taylon::rules::registry;
use taylon::scan::{DEFAULT_MAX_FILE_BYTES, scan};

/// Rule id prefix -> fixture directory.
const LANGUAGES: &[(&str, &str)] = &[
    ("py", "python"),
    ("js", "javascript"),
    ("java", "java"),
    ("go", "go"),
];

type Hits = BTreeSet<(usize, String)>;

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Every fixture file under `<language>/<kind>`, sorted.
fn fixture_files(kind: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = LANGUAGES
        .iter()
        .filter_map(|(_, dir)| std::fs::read_dir(fixtures_root().join(dir).join(kind)).ok())
        .flatten()
        .map(|e| e.expect("read fixture dir").path())
        .collect();
    files.sort();
    files
}

fn scan_hits(path: &Path) -> Hits {
    let rules = registry();
    let result = scan(path, &rules, DEFAULT_MAX_FILE_BYTES).expect("scan");
    assert!(
        result.errors.is_empty(),
        "{}: {:?}",
        path.display(),
        result.errors
    );
    assert_eq!(result.files_scanned, 1, "{} not scanned", path.display());
    result
        .findings
        .iter()
        .map(|f| (f.start.line, f.rule_id.to_string()))
        .collect()
}

fn expected_hits(path: &Path) -> Hits {
    let source = std::fs::read_to_string(path).expect("read fixture");
    let mut hits = Hits::new();
    for (i, line) in source.lines().enumerate() {
        if let Some((_, ids)) = line.split_once("expect:") {
            for id in ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                hits.insert((i + 1, id.to_string()));
            }
        }
    }
    hits
}

fn describe(label: &str, hits: &Hits) -> String {
    hits.iter()
        .map(|(line, id)| format!("\n    {label} line {line}: {id}"))
        .collect()
}

#[test]
fn vulnerable_fixtures_produce_exactly_the_expected_findings() {
    let mut report = String::new();
    for path in fixture_files("vulnerable") {
        let expected = expected_hits(&path);
        let actual = scan_hits(&path);
        let missing: Hits = expected.difference(&actual).cloned().collect();
        let extra: Hits = actual.difference(&expected).cloned().collect();
        if expected.is_empty() {
            report += &format!("\n{}: no `expect:` annotations", path.display());
        }
        if !missing.is_empty() || !extra.is_empty() {
            report += &format!(
                "\n{}:{}{}",
                path.display(),
                describe("missing", &missing),
                describe("unexpected", &extra)
            );
        }
    }
    assert!(report.is_empty(), "fixture mismatches:{report}");
}

#[test]
fn safe_fixtures_produce_no_findings() {
    let mut report = String::new();
    for path in fixture_files("safe") {
        let actual = scan_hits(&path);
        if !actual.is_empty() {
            report += &format!("\n{}:{}", path.display(), describe("unexpected", &actual));
        }
    }
    assert!(report.is_empty(), "safe fixtures with findings:{report}");
}

/// The fixture stem for each rule, e.g. `py/no-eval` -> (`python`, `no-eval`).
fn fixture_name(id: &str) -> (&'static str, &str) {
    let (prefix, name) = id.split_once('/').expect("rule id has a prefix");
    let dir = LANGUAGES
        .iter()
        .find(|(p, _)| *p == prefix)
        .map(|(_, d)| *d)
        .unwrap_or_else(|| panic!("unknown rule prefix in {id}"));
    (dir, name)
}

fn stems(dir: &str, kind: &str) -> BTreeSet<String> {
    std::fs::read_dir(fixtures_root().join(dir).join(kind))
        .map(|rd| {
            rd.map(|e| e.expect("read fixture dir").path())
                .filter_map(|p| p.file_stem()?.to_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn every_rule_has_a_vulnerable_and_a_safe_fixture() {
    let mut missing = Vec::new();
    for rule in registry() {
        let (dir, name) = fixture_name(rule.id());
        for kind in ["vulnerable", "safe"] {
            if !stems(dir, kind).contains(name) {
                missing.push(format!("{dir}/{kind}/{name}.*"));
            }
        }
    }
    assert!(missing.is_empty(), "missing fixtures: {missing:#?}");
}

#[test]
fn every_fixture_is_named_after_a_rule() {
    let names: BTreeSet<String> = registry()
        .iter()
        .map(|r| {
            let (dir, name) = fixture_name(r.id());
            format!("{dir}/{name}")
        })
        .collect();
    let mut orphans = Vec::new();
    for (_, dir) in LANGUAGES {
        for kind in ["vulnerable", "safe"] {
            for stem in stems(dir, kind) {
                if !names.contains(&format!("{dir}/{stem}")) {
                    orphans.push(format!("{dir}/{kind}/{stem}"));
                }
            }
        }
    }
    assert!(orphans.is_empty(), "fixtures with no rule: {orphans:#?}");
}

#[test]
fn rule_ids_are_unique() {
    let rules = registry();
    let mut ids: Vec<_> = rules.iter().map(|r| r.id()).collect();
    ids.sort();
    let before = ids.len();
    ids.dedup();
    assert_eq!(before, ids.len());
}
