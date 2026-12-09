//! Parallel rule execution.

use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::Serialize;

use super::{parse::parse, walk};
use crate::finding::Finding;
use crate::rules::{FileContext, Rule};

#[derive(Debug, Serialize)]
pub struct ScanError {
    pub path: PathBuf,
    pub message: String,
}

#[derive(Default, Serialize)]
pub struct ScanResult {
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub errors: Vec<ScanError>,
}

/// Scan `root` with `rules`. Returns `Err` only when the scan cannot start;
/// per-file problems are collected in `ScanResult::errors`.
pub fn scan(root: &Path, rules: &[&dyn Rule], max_bytes: u64) -> Result<ScanResult, String> {
    if !root.exists() {
        return Err(format!("path does not exist: {}", root.display()));
    }
    let files = walk::discover(root, max_bytes).map_err(|e| e.to_string())?;

    let per_file: Vec<Result<Vec<Finding>, ScanError>> = files
        .par_iter()
        .map(|file| {
            let err = |message: String| ScanError {
                path: file.path.clone(),
                message,
            };
            let source = std::fs::read_to_string(&file.path).map_err(|e| err(e.to_string()))?;
            let tree = parse(file.language, &source).map_err(err)?;
            let ctx =
                FileContext::new(&file.path, file.language, &source, &tree).with_test(file.is_test);
            let family = file.language.family();
            Ok(rules
                .iter()
                .filter(|r| r.language() == family)
                .flat_map(|r| r.check(&ctx))
                .collect())
        })
        .collect();

    let mut result = ScanResult {
        files_scanned: files.len(),
        ..Default::default()
    };
    for r in per_file {
        match r {
            Ok(f) => result.findings.extend(f),
            Err(e) => result.errors.push(e),
        }
    }
    result
        .findings
        .sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    Ok(result)
}
