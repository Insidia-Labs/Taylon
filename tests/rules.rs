use std::path::Path;

use taylon::rules::registry;
use taylon::scan::{DEFAULT_MAX_FILE_BYTES, scan};

fn scan_fixture(rel: &str) -> taylon::scan::ScanResult {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel);
    let result = scan(&path, &registry(), DEFAULT_MAX_FILE_BYTES).expect("scan");
    assert!(result.errors.is_empty(), "scan errors: {:?}", result.errors);
    assert_eq!(result.files_scanned, 1);
    result
}

#[test]
fn py_no_eval_fires_on_vulnerable() {
    let result = scan_fixture("python/vulnerable/eval.py");
    let lines: Vec<usize> = result
        .findings
        .iter()
        .filter(|f| f.rule_id == "py/no-eval")
        .map(|f| f.start.line)
        .collect();
    assert_eq!(lines, vec![5, 9, 13]);
}

#[test]
fn py_no_eval_silent_on_safe() {
    let result = scan_fixture("python/safe/eval.py");
    assert!(
        result.findings.is_empty(),
        "unexpected findings: {:#?}",
        result.findings
    );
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
