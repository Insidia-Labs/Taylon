use std::process::Command;

fn taylon() -> Command {
    Command::new(env!("CARGO_BIN_EXE_taylon"))
}

#[test]
fn version_flag_prints_name_and_version() {
    let out = taylon().arg("--version").output().expect("run taylon");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout.trim(),
        format!("taylon {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_flag_succeeds() {
    let out = taylon().arg("--help").output().expect("run taylon");
    assert!(out.status.success());
}
