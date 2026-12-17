# Taylon

A lean static security scanner for source code, written in Rust.

> Status: early development (milestone M2). `taylon scan` runs 60 AST rules for Python, JavaScript/TypeScript, Java and Go. Taint tracking, SARIF, config and baselines come next.

## Scope

Taylon does one job: scan a repository and report security issues in a form CI can act on.

- **AST rules** on tree-sitter parse trees
- **One shared taint engine** (sources, sinks, sanitizers) driven by per-language spec tables
- **Secrets scanning** with regex + entropy, redacted output
- **Output**: terminal, JSON, SARIF
- **CI support**: `.taylon.yml` config, inline suppressions, baseline file, diff mode, exit codes

Languages scanned: Python, JavaScript/TypeScript (`.js .jsx .mjs .cjs .ts .tsx`), Java and Go.

Out of scope: hosted services, a TUI, Semgrep rule compatibility, external tool bridges.

## Usage

```sh
taylon scan path/to/repo            # terminal output
taylon scan --format json src/      # JSON for tools
```

## Rules

| Issue | Python | JavaScript / TypeScript | Java | Go |
|-------|--------|-------------------------|------|----|
| Code execution | `py/no-eval`, `py/no-exec` | `js/no-eval`, `js/vm-code-exec` | `java/script-injection` | |
| OS command injection | `py/os-command`, `py/subprocess-shell` | `js/command-injection` | `java/command-injection` | `go/command-injection` |
| SQL / NoSQL injection | `py/sql-injection` | `js/sql-injection`, `js/nosql-injection` | `java/sql-injection` | `go/sql-injection` |
| Unsafe deserialization | `py/unsafe-deserialization` | `js/unsafe-deserialization` | `java/unsafe-deserialization` | |
| XML external entities | | | `java/xxe` | |
| Weak hash | `py/weak-hash` | `js/weak-hash` | `java/weak-hash` | `go/weak-hash` |
| Weak cipher / ECB | `py/weak-cipher` | `js/weak-cipher` | `java/weak-cipher` | `go/weak-cipher` |
| TLS verification disabled | `py/tls-verify-disabled` | `js/tls-verify-disabled` | `java/tls-verify-disabled` | `go/tls-verify-disabled` |
| SSRF | `py/ssrf` | `js/ssrf` | `java/ssrf` | `go/ssrf` |
| Path traversal | `py/path-traversal` | `js/path-traversal` | `java/path-traversal` | `go/path-traversal` |
| XSS | `py/xss` | `js/xss` | `java/xss` | `go/xss` |
| Open redirect | | `js/open-redirect` | | `go/open-redirect` |
| CSRF protection off | `py/csrf-exempt` | | `java/csrf-disabled` | |
| Hardcoded credentials | `py/hardcoded-secret` | `js/hardcoded-secret` | `java/hardcoded-secret` | `go/hardcoded-secret` |
| Predictable randomness | `py/insecure-random` | `js/insecure-random` | `java/insecure-random` | `go/insecure-random` |
| JWT signature not checked | `py/jwt-no-verify` | | | |
| Debug mode on | `py/flask-debug` | | | |
| Race-prone temp file | `py/tempfile-mktemp` | | | |
| Insecure cookie flags | | | `java/cookie-insecure` | `go/cookie-insecure` |

Until the taint engine lands (M3), injection rules match syntax only: a
string built by interpolation or concatenation reaching a sink, or request
data passed straight to it. Values that reach a sink through variables are
not followed yet.

## Adding a rule

Most rules are data: a list of callees plus conditions on their arguments
(`src/rules/call.rs`), in `src/rules/<language>.rs`. Each rule needs two
fixtures named after it, `tests/fixtures/<language>/vulnerable/<name>.*` and
`tests/fixtures/<language>/safe/<name>.*`. Mark every line that must be
reported with a comment `expect: <rule-id>`; the test fails on any missing
or extra finding, and on any finding in a safe fixture.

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
