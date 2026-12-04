//! Command-line interface.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::exit;
use crate::report;
use crate::rules;
use crate::scan::{self, DEFAULT_MAX_FILE_BYTES};

#[derive(Parser, Debug)]
#[command(name = "taylon", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Scan a file or directory (the default command).
    Scan(ScanArgs),
}

#[derive(Args, Debug, Default)]
struct ScanArgs {
    /// File or directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Output format.
    #[arg(long, short, value_enum, default_value_t = Format::Terminal)]
    format: Format,

    /// Skip files larger than this many bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_FILE_BYTES)]
    max_file_size: u64,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum Format {
    #[default]
    Terminal,
    Json,
}

/// Parse arguments, run, and return the process exit code.
pub fn run() -> u8 {
    let cli = Cli::parse();
    let args = match cli.command {
        Some(Command::Scan(args)) => args,
        None => ScanArgs {
            path: PathBuf::from("."),
            max_file_size: DEFAULT_MAX_FILE_BYTES,
            ..Default::default()
        },
    };
    run_scan(&args)
}

fn run_scan(args: &ScanArgs) -> u8 {
    let rules = rules::registry();
    let result = match scan::scan(&args.path, &rules, args.max_file_size) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("taylon: {e}");
            return exit::ERROR;
        }
    };

    let stdout = io::stdout();
    let mut out = stdout.lock();
    let written = match args.format {
        Format::Terminal => report::terminal::write(&mut out, &result),
        Format::Json => report::json::write(&mut out, &result),
    };
    match written.and_then(|()| out.flush()) {
        Ok(()) => {}
        // Reader went away (e.g. `| head`): not our error, keep the scan's code.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
        Err(e) => {
            eprintln!("taylon: writing output: {e}");
            return exit::ERROR;
        }
    }

    // An incomplete scan outranks findings: CI must not treat it as a pass.
    if !result.errors.is_empty() {
        exit::ERROR
    } else if !result.findings.is_empty() {
        exit::FINDINGS
    } else {
        exit::CLEAN
    }
}
