//! Go rules.
//!
//! Package-level callees are written with their full import path
//! (`os/exec.Command`): see `lang::go`.

use tree_sitter::Node;

use super::call::{CallRule, Cond::*, NodeRule, Sink, is_shell};
use super::hardcoded::{self, HardcodedSecret};
use super::random::{self, InsecureRandom};
use super::{FileContext, Rule};
use crate::enums::{Language, Severity};

pub(super) fn rules() -> Vec<&'static dyn Rule> {
    let mut rules: Vec<&'static dyn Rule> = CALL_RULES.iter().map(|r| r as &dyn Rule).collect();
    rules.extend([
        &HARDCODED_SECRET as &dyn Rule,
        &INSECURE_RANDOM,
        &TLS_VERIFY_DISABLED,
        &COOKIE_INSECURE,
    ]);
    rules
}

const GO: Language = Language::Go;

/// Request data in net/http, gorilla/mux, gin and echo.
const REQUEST_DATA: &[&str] = &[
    ".URL.Query()",
    ".URL.Path",
    ".URL.RawQuery",
    ".FormValue(",
    ".PostFormValue(",
    ".Form.Get(",
    ".PostForm.Get(",
    ".Header.Get(",
    "mux.Vars(",
    ".Param(",
    ".Query(",
    ".DefaultQuery(",
    ".PostForm(",
    ".QueryParam(",
    ".FormFile(",
];

/// Calls that escape a value for HTML.
const HTML_ENCODERS: &[&str] = &["html.EscapeString", "HTMLEscape", "sanitize", "Sanitize"];

static HARDCODED_SECRET: HardcodedSecret = HardcodedSecret {
    id: "go/hardcoded-secret",
    language: GO,
    bindings: hardcoded::GO,
};

static INSECURE_RANDOM: InsecureRandom = InsecureRandom {
    id: "go/insecure-random",
    language: GO,
    sinks: &[Sink {
        callees: &["math/rand.*", "math/rand/v2.*"],
        when: &[],
    }],
    namers: random::GO,
};

static CALL_RULES: &[CallRule] = &[
    CallRule {
        id: "go/command-injection",
        language: GO,
        severity: Severity::High,
        cwe: 78,
        message: "Shell command built from a non-literal value; run the program directly with fixed arguments",
        sinks: &[
            // exec.Command("sh", "-c", cmd)
            Sink {
                callees: &["os/exec.Command"],
                when: &[ArgStr(0, is_shell), ArgDynamic(2)],
            },
            // exec.CommandContext(ctx, "sh", "-c", cmd)
            Sink {
                callees: &["os/exec.CommandContext"],
                when: &[ArgStr(1, is_shell), ArgDynamic(3)],
            },
        ],
    },
    CallRule {
        id: "go/sql-injection",
        language: GO,
        severity: Severity::High,
        cwe: 89,
        message: "SQL built with concatenation or fmt.Sprintf; use query placeholders instead",
        sinks: &[
            Sink {
                callees: &[
                    "*.Query",
                    "*.QueryRow",
                    "*.Exec",
                    "*.MustExec",
                    "*.Prepare",
                    "*.Queryx",
                    "*.QueryRowx",
                    "*.Raw",
                ],
                when: &[ArgSql(0)],
            },
            // Context variants, and sqlx's `Get`/`Select` into a destination.
            Sink {
                callees: &[
                    "*.QueryContext",
                    "*.QueryRowContext",
                    "*.ExecContext",
                    "*.PrepareContext",
                    "*.QueryxContext",
                    "*.Get",
                    "*.Select",
                ],
                when: &[ArgSql(1)],
            },
        ],
    },
    CallRule {
        id: "go/weak-hash",
        language: GO,
        severity: Severity::Medium,
        cwe: 328,
        message: "MD5/SHA-1 are broken for security use; use SHA-256 or better",
        sinks: &[Sink {
            callees: &[
                "crypto/md5.New",
                "crypto/md5.Sum",
                "crypto/sha1.New",
                "crypto/sha1.Sum",
                "golang.org/x/crypto/md4.New",
            ],
            when: &[],
        }],
    },
    CallRule {
        id: "go/weak-cipher",
        language: GO,
        severity: Severity::High,
        cwe: 327,
        message: "DES, 3DES, RC4 and Blowfish are weak ciphers; use AES-GCM or ChaCha20-Poly1305",
        sinks: &[Sink {
            callees: &[
                "crypto/des.NewCipher",
                "crypto/des.NewTripleDESCipher",
                "crypto/rc4.NewCipher",
                "golang.org/x/crypto/blowfish.NewCipher",
            ],
            when: &[],
        }],
    },
    CallRule {
        id: "go/ssrf",
        language: GO,
        severity: Severity::Medium,
        cwe: 918,
        message: "Request URL host comes from a runtime value; validate it against an allowlist",
        sinks: &[
            Sink {
                // `http.Get` and `client.Get` alike.
                callees: &["*.Get", "*.Head", "*.Post", "*.PostForm"],
                when: &[ArgHostDynamic(0)],
            },
            Sink {
                callees: &["net/http.NewRequest"],
                when: &[ArgHostDynamic(1)],
            },
            Sink {
                callees: &["net/http.NewRequestWithContext"],
                when: &[ArgHostDynamic(2)],
            },
        ],
    },
    CallRule {
        id: "go/path-traversal",
        language: GO,
        severity: Severity::High,
        cwe: 22,
        message: "File path built from request data; clean it and check it stays inside the allowed directory",
        sinks: &[Sink {
            callees: &[
                "os.Open",
                "os.OpenFile",
                "os.Create",
                "os.ReadFile",
                "os.WriteFile",
                "os.Remove",
                "os.RemoveAll",
                "io/ioutil.ReadFile",
                "io/ioutil.WriteFile",
                "net/http.ServeFile",
                "*.File",
                "*.Attachment",
            ],
            when: &[Mentions(REQUEST_DATA)],
        }],
    },
    CallRule {
        id: "go/xss",
        language: GO,
        severity: Severity::High,
        cwe: 79,
        message: "Request data written to the response without HTML escaping; use html/template",
        sinks: &[
            Sink {
                callees: &[
                    "fmt.Fprint",
                    "fmt.Fprintf",
                    "fmt.Fprintln",
                    "io.WriteString",
                    "*.Write",
                    "*.WriteString",
                ],
                when: &[Mentions(REQUEST_DATA), NotMentions(HTML_ENCODERS)],
            },
            // html/template trusts these types as already safe.
            Sink {
                callees: &[
                    "html/template.HTML",
                    "html/template.HTMLAttr",
                    "html/template.JS",
                    "html/template.CSS",
                    "html/template.URL",
                ],
                when: &[ArgDynamic(0)],
            },
        ],
    },
    CallRule {
        id: "go/open-redirect",
        language: GO,
        severity: Severity::Medium,
        cwe: 601,
        message: "Redirect target comes from request data; allow only relative paths or known hosts",
        // `http.Redirect(w, r, url, code)`, gin/echo `c.Redirect(code, url)`.
        sinks: &[Sink {
            callees: &["*.Redirect"],
            when: &[Mentions(REQUEST_DATA)],
        }],
    },
];

static TLS_VERIFY_DISABLED: NodeRule = NodeRule {
    id: "go/tls-verify-disabled",
    language: GO,
    severity: Severity::High,
    cwe: 295,
    message: "TLS certificate verification is disabled; connections can be intercepted",
    sinks: &[],
    nodes: skips_tls_verify,
};

/// `tls.Config{InsecureSkipVerify: true}` and `cfg.InsecureSkipVerify = true`.
fn skips_tls_verify(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    sets_field(ctx, node, "InsecureSkipVerify", "true")
}

static COOKIE_INSECURE: NodeRule = NodeRule {
    id: "go/cookie-insecure",
    language: GO,
    severity: Severity::Low,
    cwe: 614,
    message: "Cookie sent without the Secure or HttpOnly flag",
    sinks: &[],
    nodes: insecure_cookie_flag,
};

/// `http.Cookie{Secure: false}` or `cookie.HttpOnly = false`.
fn insecure_cookie_flag(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    let flag_off = ["Secure", "HttpOnly"]
        .iter()
        .any(|f| sets_field(ctx, node, f, "false"));
    flag_off && (node.kind() == "assignment_statement" || in_literal_of_type(ctx, node, "Cookie"))
}

/// A keyed element `field: value` in a composite literal, or an
/// assignment `x.field = value`.
fn sets_field(ctx: &FileContext<'_>, node: Node<'_>, field: &str, value: &str) -> bool {
    let (key, val) = match node.kind() {
        "keyed_element" => (
            node.child_by_field_name("key"),
            node.child_by_field_name("value"),
        ),
        "assignment_statement" => (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ),
        _ => return false,
    };
    let (Some(key), Some(val)) = (key, val) else {
        return false;
    };
    let key = ctx.text(key);
    let key_matches = match node.kind() {
        "keyed_element" => key == field,
        _ => key.rsplit('.').next() == Some(field) && key.contains('.'),
    };
    key_matches && ctx.text(val) == value
}

/// True when `element` sits directly in a composite literal whose type
/// name ends with `type_name` (`http.Cookie`, `&http.Cookie`).
fn in_literal_of_type(ctx: &FileContext<'_>, element: Node<'_>, type_name: &str) -> bool {
    element
        .parent()
        .filter(|p| p.kind() == "literal_value")
        .and_then(|p| p.parent())
        .filter(|p| p.kind() == "composite_literal")
        .and_then(|p| p.child_by_field_name("type"))
        .is_some_and(|t| ctx.text(t).ends_with(type_name))
}
