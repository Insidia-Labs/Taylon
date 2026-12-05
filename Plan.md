# Taylon: lean rebuild plan for foxguard

Dec 4, 2026 · @Rushi

**Status:** draft for Rushi's approval. No code has been written yet.

## TL;DR

foxguard is a Rust security scanner (SAST + secrets + dependency checks) built on tree-sitter. The snapshot studied (v0.14.3, commit `2668a13`, 29 Nov 2026) has about 127,000 lines of Rust in `src/`, 16,500 lines of tests and 35 MB of vendored grammar code. Most of that is not the scanner: it is a hosted GitHub App, a full terminal UI, a Semgrep compatibility layer, CodeQL/Coccinelle bridges, post-quantum compliance reporting, a website, a VS Code extension and packaging for npm/PyPI.

The proposal: rebuild Taylon as a single Rust crate that does one job well: scan a repo, run AST rules plus one shared taint engine, find secrets, and output terminal/JSON/SARIF with baseline and diff support for CI. Start with Python, JavaScript/TypeScript and Java, add Go next. My rough estimate (a guess, not measured) is that a solid v0.1 lands around 8,000 to 12,000 lines, under a tenth of foxguard.

## License check

- **foxguard:** dual licensed MIT OR Apache-2.0 (Copyright (c) 2026 Peak Twilight). We may pick either.
- **Taylon:** GNU AGPL-3.0.
- **Compatible.** Both MIT and Apache-2.0 code can be included in an AGPL-3.0 project. The combined work ships under AGPL-3.0.
- **What we must do if we copy or adapt any foxguard code:** keep the original copyright and license text. Plan: add a `THIRD_PARTY_NOTICES.md` with foxguard's MIT notice, and a one-line header on any file that is substantially ported (`Portions derived from foxguard, MIT License, Copyright (c) 2026 Peak Twilight`).
- **Branding:** the licence covers code, not names or logos. Do not use the foxguard name, fox artwork or 0sec marks. The tool, binary and config file should be called Taylon (`taylon`, `.taylon.yml`).
- **AGPL note for us:** anyone who runs a modified Taylon as a network service must offer its source. That is fine for a CLI scanner, but it matters if Taylon later becomes a hosted service.
- Not legal advice; this is the standard reading of these licences.

## What foxguard is made of

| Area | Rust lines (approx.) | What it does |
|------|---------------------:|--------------|
| `src/rules/` language rules | ~35k | Hand-written AST rules for ~20 languages, 262 `impl_rule!` uses |
| `src/rules/*_taint.rs` | ~25k | 14 separate per-language taint engines, each 600 to 3,300 lines, plus a shared `taint_engine.rs` |
| `src/rules/semgrep_*` | ~27k | Semgrep/OpenGrep YAML compatibility and its own taint mode (`semgrep_taint.rs` alone is 19,382 lines) |
| `src/tui/` | ~9.3k | Interactive terminal review UI (ratatui) |
| `src/github_app/` + its binary | ~10k | Hosted GitHub App webhook server (axum, tokio, JWT) |
| `src/engine/` | ~7k | Scanner core (3.6k) plus CodeQL (1.9k) and Coccinelle (0.9k) bridges |
| `src/report/` | ~3.7k | Terminal, JSON, SARIF, CycloneDX CBOM, Semgrep JSON, GitHub PR comments |
| `src/bin/` other | ~3k | MCP server, editor adapter, registry coverage tool |
| Top-level modules | ~12k | config (2.1k!), deps/SCA (1.6k), app, baseline, diff, secrets, PQC certscan, CNSA 2.0 compliance, PR policy |
| Non-Rust | n/a | `vendor/` grammars (35 MB), `www/` site, VS Code extension, Claude Code plugin, npm/PyPI packaging, Dockerfile, benchmarks |

Also worth knowing: foxguard's own `AGENTS.md` says the repo is no longer the source of truth. Development moved to `crates/foxguard` in `0sec-labs/0security`, and this repo's scanner code "is already behind". I could not open that repo from this session, so this plan is based on the public foxguard snapshot. That is fine for a lean rebuild, since we are not tracking upstream.

## Keep: the core

1. File walking with `.gitignore` support, path excludes and a max file size (`ignore` crate).
2. Parsing with tree-sitter via published grammar crates.
3. Rule trait + registry: `id`, `severity`, `cwe`, `description`, `language`, `check(source, tree) -> Vec<Finding>`. Keep foxguard's trait shape, it is clean.
4. One taint engine (intra-procedural first): sources, sinks, sanitizers and propagation, driven by a per-language spec table instead of a hand-written engine per language.
5. Secrets scanning: regex + entropy, redacted output (foxguard's is only ~440 lines, a good model).
6. Reports: terminal, JSON, SARIF (SARIF unlocks GitHub code scanning for free).
7. Config `.taylon.yml`: excluded paths, disabled rules, minimum severity. Plus inline suppressions (`# taylon-ignore: rule-id`).
8. Baseline + diff mode: suppress known findings, and "only show what this branch added". This is what makes a scanner usable in CI.
9. Exit codes for CI: 0 clean, 1 findings, 2 scan error.
10. Parallel scanning with `rayon`.

## Drop: and why

| Drop | Why |
|------|-----|
| GitHub App server (~10k lines + axum/tokio/JWT) | A hosted SaaS product, not a scanner. SARIF upload via a GitHub Action covers PR annotations. |
| TUI (~9.3k lines + ratatui/crossterm) | Nice to have, large, high maintenance. JSON/SARIF in editors and GitHub covers review. |
| Semgrep compatibility layer (~27k lines + parity tests) | The single biggest chunk. It chases another tool's rule format and edge cases. Our own rule format is simpler. |
| CodeQL and Coccinelle bridges (~2.8k) | Shell out to external tools; out of scope for a fast, self-contained scanner. |
| PQC audit, CNSA 2.0, CycloneDX CBOM, X.509 cert scan (~2.6k + crypto deps) | Niche compliance features. Weak-crypto rules stay as normal rules. |
| PR security policy, GitHub PR comment reporter, editor adapter binary, registry-coverage tool | Product and integration surface on top of the core. |
| MCP server (~840 lines) | Deferred, not rejected. Easy to add later on top of JSON output. |
| 14 copy-pasted taint engines | Replaced by one engine plus data tables. This is the main structural cleanup. |
| Long-tail languages (Swift, Kotlin, Scala, Elixir, OCaml, Haskell, Clojure, Apex, Groovy, Dart, Solidity, HCL, Containerfile, XML, HTML, C, Bash...) | Add only on demand. Each one costs grammar deps, rules and fixtures. |
| `vendor/` grammars (35 MB), `build.rs` + `cc` | Use published tree-sitter crates instead. |
| Website, VS Code extension, Claude Code plugin, npm/PyPI/Docker packaging, benchmarks, kernel/cardano rule packs | Not the product. `cargo install` and GitHub release binaries are enough at first. |

## Proposed layout

```text
Taylon/
  Cargo.toml              single crate, binary `taylon`
  LICENSE                 AGPL-3.0 (existing)
  THIRD_PARTY_NOTICES.md  foxguard MIT notice, if we port code
  README.md
  src/
    main.rs               entry, exit codes
    cli.rs                clap: scan (default), secrets, diff, baseline
    config.rs             .taylon.yml
    finding.rs            Finding, Severity, Location
    scan/
      walk.rs             file discovery, excludes, size limits
      parse.rs            tree-sitter parse per language
      runner.rs           parallel rule execution, suppressions
    lang/mod.rs           Language enum, extension map, grammar handles
    rules/
      mod.rs              Rule trait + registry
      python.rs
      javascript.rs       (JS + TS)
      java.rs
      go.rs               (phase 2)
    taint/
      engine.rs           one shared engine
      spec.rs             Source/Sink/Sanitizer types
      specs/python.rs, specs/javascript.rs, ...
    secrets.rs
    baseline.rs           fingerprints
    diff.rs               git changed files / merge-base
    report/
      terminal.rs, json.rs, sarif.rs
  tests/
    fixtures/<lang>/{vulnerable,safe}/...
    rules.rs              each rule: fires on vulnerable, silent on safe
    cli.rs                end-to-end, exit codes, output formats
  .github/workflows/ci.yml  fmt, clippy, test
```

Dependencies kept small: `clap`, `tree-sitter` + grammar crates (Python, JS, TS, Java, later Go), `ignore`, `rayon`, `regex`, `serde`/`serde_json`/`serde_yaml_ng`, `sha2` (fingerprints), `colored`. Dev: `insta` for snapshot tests. Compare foxguard's ~60 direct dependencies.

## Milestones

- **M0: Scaffold (half a day).** Cargo project, CI (fmt, clippy, test), notices file, README with scope. Done when `taylon --version` runs in CI.
- **M1: Walking skeleton (1 to 2 days).** `taylon scan <path>` walks files, parses Python, runs one rule (`py/no-eval`), prints terminal and JSON output, and returns the right exit code. One fixture test. Done when the full pipeline works end to end for one rule.
- **M2: Python + JS/TS + Java rule pack (about 1.5 weeks).** Roughly 15 to 20 high-signal AST rules per language: eval/exec, command injection, SQL string building, path traversal, insecure deserialization, weak hashes/ciphers, hardcoded secrets, disabled TLS verification, SSRF, XSS sinks (JS). Java adds `Runtime.exec`/`ProcessBuilder`, JDBC `Statement` with concatenated SQL, `ObjectInputStream.readObject`, XXE-prone XML parser factories, `MessageDigest` MD5/SHA-1, `Cipher` DES/ECB, trust-all `TrustManager`/`HostnameVerifier`, `java.util.Random` for tokens, and Spring/servlet response writes. Every rule gets a vulnerable and a safe fixture.
- **M3: Taint engine v1 (about 1 week).** Shared intra-procedural engine with spec tables for Python and JS. Converts the injection rules from pattern-only to source-to-sink, which is where most false positives drop.
- **M4: CI-ready (3 to 5 days).** SARIF output, `.taylon.yml`, inline suppressions, baseline file, `taylon diff <branch>`, `taylon secrets`. Done when Taylon can gate a PR in GitHub Actions with SARIF upload. This is the v0.1 release.
- **M5: Go + Java taint (about 1 week).** Go rules + taint specs, and a Java taint spec on top of the M2 Java rules. The engine should not need per-language code beyond small hooks.
- **M6: Optional, on demand.** Dependency scanning via OSV (lockfiles: `package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`), cross-file taint, autofix, a thin GitHub Action, pre-commit hook, MCP server.

Durations are rough guesses for one developer working with Claude, not measured.

## Decisions needed from Rushi

1. **Port vs clean rewrite.** Recommended: selective port. Write Taylon's structure fresh, and adapt foxguard's rule logic and taint ideas where useful, with the notice kept. A pure clean-room rewrite is slower and gains little, since the licence allows reuse.
2. **Language: stay in Rust.** Recommended, since it matches foxguard (easy to port from) and tree-sitter's native API.
3. **v0.1 language set.** Decided: Python + JS/TS + Java rules in v0.1, then Go.
4. **Name.** Binary `taylon`, config `.taylon.yml`, rule ids like `py/no-eval`. No foxguard branding.

## First steps once approved

1. M0 scaffold and CI, committed to Taylon.
2. M1 walking skeleton with one rule and one test.
3. Check in after M1 so you can see the shape before the rule pack grows.
