//! File discovery.

use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

use crate::enums::Language;

/// Files larger than this are skipped (likely generated or minified).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;

pub struct SourceFile {
    pub path: PathBuf,
    pub language: Language,
    /// Test code, judged from the path below the scan root.
    pub is_test: bool,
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
                is_test: root.file_name().is_some_and(|f| is_test_path(Path::new(f))),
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
            let is_test = is_test_path(entry.path().strip_prefix(root).unwrap_or(entry.path()));
            files.push(SourceFile {
                path: entry.into_path(),
                language,
                is_test,
            });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Directories that hold tests, fixtures and mocks.
const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "testdata",
    "testing",
    "fixtures",
    "__fixtures__",
    "__mocks__",
];

/// True for test code: files in a test directory, or named like a test in
/// any supported language (`test_x.py`, `x_test.py`, `conftest.py`,
/// `x.test.ts`, `x.spec.js`, `XTest.java`, `XIT.java`, `x_test.go`).
pub fn is_test_path(rel: &Path) -> bool {
    let parts: Vec<&str> = rel.iter().filter_map(|c| c.to_str()).collect();
    let Some((file, dirs)) = parts.split_last() else {
        return false;
    };
    if dirs.iter().any(|d| TEST_DIRS.contains(d)) {
        return true;
    }
    let python = file.ends_with(".py")
        && (file.starts_with("test_") || file.ends_with("_test.py") || *file == "conftest.py");
    let js = file.contains(".test.") || file.contains(".spec.");
    let java = ["Test.java", "Tests.java", "IT.java"]
        .iter()
        .any(|s| file.ends_with(s));
    let go = file.ends_with("_test.go");
    python || js || java || go
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_test_paths() {
        for p in [
            "tests/settings.py",
            "app/test_views.py",
            "app/views_test.py",
            "conftest.py",
            "src/app.test.ts",
            "src/app.spec.jsx",
            "src/__tests__/app.js",
            "src/test/java/com/x/AppTest.java",
            "src/main/java/com/x/AppIT.java",
            "pkg/auth/token_test.go",
        ] {
            assert!(is_test_path(Path::new(p)), "{p}");
        }
    }

    #[test]
    fn leaves_application_code_alone() {
        for p in [
            "app/settings.py",
            "app/testing_utils_extra.py",
            "src/contest.ts",
            "src/main/java/com/x/Attest.java",
            "pkg/auth/contest.go",
            "latest/app.js",
        ] {
            assert!(!is_test_path(Path::new(p)), "{p}");
        }
    }
}
