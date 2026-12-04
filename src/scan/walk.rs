//! File discovery.

use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

use crate::lang::Language;

/// Files larger than this are skipped (likely generated or minified).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SourceFile {
    pub path: PathBuf,
    pub language: Language,
}

/// Collect source files under `root`, honouring .gitignore and hidden-file
/// rules. A file passed directly is scanned even if it would be ignored.
pub fn discover(root: &Path, max_bytes: u64) -> Result<Vec<SourceFile>, ignore::Error> {
    let mut files = Vec::new();
    if root.is_file() {
        if let Some(language) = Language::from_path(root) {
            files.push(SourceFile {
                path: root.to_path_buf(),
                language,
            });
        }
        return Ok(files);
    }
    let walker = WalkBuilder::new(root)
        .max_filesize(Some(max_bytes))
        .require_git(false)
        .build();
    for entry in walker {
        let entry = entry?;
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        if let Some(language) = Language::from_path(entry.path()) {
            files.push(SourceFile {
                path: entry.into_path(),
                language,
            });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}
