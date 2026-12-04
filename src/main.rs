//! Taylon: a lean static security scanner.

use std::process::ExitCode;

use clap::Parser;

/// Exit codes shared with CI: 0 clean, 1 findings, 2 scan error.
#[allow(dead_code)]
mod exit {
    pub const CLEAN: u8 = 0;
    pub const FINDINGS: u8 = 1;
    pub const ERROR: u8 = 2;
}

#[derive(Parser, Debug)]
#[command(name = "taylon", version, about)]
struct Cli {}

fn main() -> ExitCode {
    let _cli = Cli::parse();
    eprintln!("taylon: no scan implemented yet (milestone M0)");
    ExitCode::from(exit::CLEAN)
}
