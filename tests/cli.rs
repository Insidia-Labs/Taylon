use std::path::PathBuf;
use std::process::{Command, Output};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/python")
}

fn taylon(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_taylon"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run taylon")
}

fn path_arg(p: PathBuf) -> String {
    p.to_str().unwrap().to_string()
}

#[test]
fn version_flag_prints_name_and_version() {
    let out = taylon(&["--version"]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout.trim(),
        format!("taylon {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_flag_succeeds() {
    assert!(taylon(&["--help"]).status.success());
}

#[test]
fn clean_scan_exits_0() {
    let out = taylon(&["scan", &path_arg(fixtures().join("safe/no-eval.py"))]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("0 findings in 1 file scanned"), "{stdout}");
}

#[test]
fn findings_exit_1_with_terminal_output() {
    let out = taylon(&["scan", &path_arg(fixtures().join("vulnerable/no-eval.py"))]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("no-eval.py:5:12 high [py/no-eval CWE-95]"),
        "{stdout}"
    );
    assert!(stdout.contains("3 findings in 1 file scanned"), "{stdout}");
}

#[test]
fn json_output_is_valid_and_complete() {
    let out = taylon(&[
        "scan",
        "--format",
        "json",
        &path_arg(fixtures().join("vulnerable/no-eval.py")),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(v["tool"], "taylon");
    assert_eq!(v["files_scanned"], 1);
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3);
    let first = &findings[0];
    assert_eq!(first["rule_id"], "py/no-eval");
    assert_eq!(first["severity"], "high");
    assert_eq!(first["cwe"], 95);
    assert_eq!(first["start"]["line"], 5);
    assert_eq!(first["snippet"], "return eval(expr)  # expect: py/no-eval");
    assert!(v["errors"].as_array().unwrap().is_empty());
}

#[test]
fn missing_path_exits_2() {
    let out = taylon(&["scan", "/definitely/not/here"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("path does not exist"), "{stderr}");
}

#[test]
fn unparseable_file_is_reported_as_error_exit_2() {
    let dir = std::env::temp_dir().join(format!("taylon-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Invalid UTF-8 cannot be read as source.
    std::fs::write(dir.join("bad.py"), [0xff, 0xfe, 0x00]).unwrap();
    let out = taylon(&["scan", "--format", "json", &path_arg(dir.clone())]);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["errors"].as_array().unwrap().len(), 1);
}

#[test]
fn credentials_in_test_files_are_not_reported() {
    let dir = std::env::temp_dir().join(format!("taylon-secrets-{}", std::process::id()));
    let secret = "DB_PASSWORD = \"s3cr3t-Pa55word\"\n";
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::create_dir_all(dir.join("app")).unwrap();
    std::fs::write(dir.join("tests/conftest.py"), secret).unwrap();
    std::fs::write(dir.join("app/test_settings.py"), secret).unwrap();
    std::fs::write(dir.join("app/settings.py"), secret).unwrap();
    let out = taylon(&["scan", "--format", "json", &path_arg(dir.clone())]);
    std::fs::remove_dir_all(&dir).ok();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let paths: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert!(paths[0].ends_with("app/settings.py"), "{paths:?}");
}

#[test]
fn secret_values_never_appear_in_output() {
    let dir = std::env::temp_dir().join(format!("taylon-redact-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("settings.py"),
        "PASSWORD = \"abc\" + \"D3fgh1jkL\"\nTOKEN = \"abc\" \"Q9rStUvWx\"\n",
    )
    .unwrap();
    let out = taylon(&["scan", "--format", "json", &path_arg(dir.clone())]);
    std::fs::remove_dir_all(&dir).ok();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), 2, "{stdout}");
    for part in ["D3fgh1jkL", "Q9rStUvWx"] {
        assert!(!stdout.contains(part), "secret leaked: {stdout}");
    }
}

#[test]
fn deeply_nested_expressions_do_not_crash_the_scan() {
    let dir = std::env::temp_dir().join(format!("taylon-deep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let concat = format!("eval(\"a\"{})\n", " + x".repeat(50_000));
    let chain = format!("a{}.run()\n", ".b".repeat(50_000));
    std::fs::write(dir.join("deep.py"), concat + &chain).unwrap();
    let out = taylon(&["scan", "--format", "json", &path_arg(dir.clone())]);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
