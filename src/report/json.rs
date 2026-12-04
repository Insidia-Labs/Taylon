use std::io::{self, Write};

use serde::Serialize;

use crate::scan::ScanResult;

#[derive(Serialize)]
struct Report<'a> {
    tool: &'static str,
    version: &'static str,
    #[serde(flatten)]
    result: &'a ScanResult,
}

pub fn write(out: &mut impl Write, result: &ScanResult) -> io::Result<()> {
    let report = Report {
        tool: "taylon",
        version: env!("CARGO_PKG_VERSION"),
        result,
    };
    serde_json::to_writer_pretty(&mut *out, &report)?;
    writeln!(out)
}
