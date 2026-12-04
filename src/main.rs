use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(taylon::cli::run())
}
