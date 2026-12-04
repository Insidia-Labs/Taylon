# Taylon

A lean static security scanner for source code, written in Rust.

> Status: early development (milestone M0, scaffold). It does not scan anything yet.

## Scope

Taylon does one job: scan a repository and report security issues in a form CI can act on.

- **AST rules** on tree-sitter parse trees
- **One shared taint engine** (sources, sinks, sanitizers) driven by per-language spec tables
- **Secrets scanning** with regex + entropy, redacted output
- **Output**: terminal, JSON, SARIF
- **CI support**: `.taylon.yml` config, inline suppressions, baseline file, diff mode, exit codes

Languages scanned: Python and JavaScript/TypeScript first, then Go and Java.

Out of scope: hosted services, a TUI, Semgrep rule compatibility, external tool bridges.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No findings |
| 1 | Findings reported |
| 2 | Scan error |

## Build

```sh
cargo build --release
./target/release/taylon --version
```

## License

GNU AGPL-3.0. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
