//! JavaScript and TypeScript rules (`.js`, `.jsx`, `.ts`, `.tsx`, ...).

use tree_sitter::Node;

use super::call::{CallRule, Cond::*, NodeRule, Sink, weak_cipher_name, weak_hash_name};
use super::hardcoded::{self, HardcodedSecret};
use super::random::{self, InsecureRandom};
use super::{FileContext, Rule};
use crate::enums::{Language, Severity};
use crate::lang::javascript::properties;
use crate::lang::syntax::{StrExpr, named_children};

pub(super) fn rules() -> Vec<&'static dyn Rule> {
    let mut rules: Vec<&'static dyn Rule> = CALL_RULES.iter().map(|r| r as &dyn Rule).collect();
    rules.extend(NODE_RULES.iter().map(|r| r as &dyn Rule));
    rules.extend([&HARDCODED_SECRET as &dyn Rule, &INSECURE_RANDOM]);
    rules
}

const JS: Language = Language::JavaScript;

/// Request data in Express, Koa and similar frameworks.
const REQUEST_DATA: &[&str] = &[
    "req.query",
    "req.params",
    "req.body",
    "req.cookies",
    "req.headers",
    "req.url",
    "request.query",
    "request.params",
    "request.body",
    "ctx.query",
    "ctx.params",
    "ctx.request.body",
];

/// Request data that can hold objects (`?a[$ne]=1`, JSON bodies), not just
/// strings: the inputs that can smuggle MongoDB operators.
const OPERATOR_CARRYING_DATA: &[&str] = &[
    "req.query",
    "req.body",
    "request.query",
    "request.body",
    "ctx.query",
    "ctx.request.body",
];

/// URL data an attacker controls in the browser.
const CLIENT_URL_DATA: &[&str] = &[
    "location.search",
    "location.hash",
    "document.referrer",
    "URLSearchParams",
    "searchParams",
    "window.name",
];

/// Calls that make a value safe to insert as HTML.
const SANITIZERS: &[&str] = &["sanitize", "DOMPurify", "escape"];

static HARDCODED_SECRET: HardcodedSecret = HardcodedSecret {
    id: "js/hardcoded-secret",
    language: JS,
    bindings: hardcoded::JAVASCRIPT,
};

static INSECURE_RANDOM: InsecureRandom = InsecureRandom {
    id: "js/insecure-random",
    language: JS,
    sinks: &[Sink {
        callees: &["Math.random"],
        when: &[],
    }],
    namers: random::JAVASCRIPT,
};

static CALL_RULES: &[CallRule] = &[
    CallRule {
        id: "js/no-eval",
        language: JS,
        severity: Severity::High,
        cwe: 95,
        message: "Code evaluated from a non-literal string; this can execute attacker-controlled code",
        sinks: &[
            Sink {
                callees: &["eval", "window.eval", "globalThis.eval"],
                when: &[ArgDynamic(0)],
            },
            Sink {
                callees: &["new Function", "Function"],
                when: &[AnyArgDynamic],
            },
            Sink {
                callees: &[
                    "setTimeout",
                    "setInterval",
                    "window.setTimeout",
                    "window.setInterval",
                ],
                when: &[ArgBuilt(0)],
            },
        ],
    },
    CallRule {
        id: "js/vm-code-exec",
        language: JS,
        severity: Severity::High,
        cwe: 94,
        message: "Node's vm module runs code from a non-literal string; vm is not a security sandbox",
        sinks: &[Sink {
            callees: &[
                "vm.runInContext",
                "vm.runInNewContext",
                "vm.runInThisContext",
                "vm.compileFunction",
                "new vm.Script",
            ],
            when: &[ArgDynamic(0)],
        }],
    },
    CallRule {
        id: "js/command-injection",
        language: JS,
        severity: Severity::High,
        cwe: 78,
        message: "Shell command built from a non-literal value; use execFile/spawn with an argument array",
        sinks: &[
            Sink {
                callees: &[
                    "child_process.exec",
                    "child_process.execSync",
                    "shelljs.exec",
                ],
                when: &[ArgDynamic(0)],
            },
            Sink {
                callees: &[
                    "child_process.spawn",
                    "child_process.spawnSync",
                    "child_process.execFile",
                    "child_process.execFileSync",
                ],
                when: &[Kwarg("shell", "true"), ArgDynamic(0)],
            },
        ],
    },
    CallRule {
        id: "js/sql-injection",
        language: JS,
        severity: Severity::High,
        cwe: 89,
        message: "SQL built with string concatenation or a template; use query parameters instead",
        sinks: &[Sink {
            callees: &[
                "*.query",
                "*.execute",
                "*.raw",
                "*.whereRaw",
                "*.$queryRawUnsafe",
                "*.$executeRawUnsafe",
            ],
            when: &[ArgSql(0)],
        }],
    },
    CallRule {
        id: "js/nosql-injection",
        language: JS,
        severity: Severity::High,
        cwe: 943,
        message: "Request data used directly in a database query; it can carry query operators like $ne",
        sinks: &[Sink {
            callees: &[
                "*.find",
                "*.findOne",
                "*.findOneAndUpdate",
                "*.findOneAndDelete",
                "*.updateOne",
                "*.updateMany",
                "*.deleteOne",
                "*.deleteMany",
                "*.countDocuments",
            ],
            when: &[Mentions(OPERATOR_CARRYING_DATA)],
        }],
    },
    CallRule {
        id: "js/weak-hash",
        language: JS,
        severity: Severity::Medium,
        cwe: 328,
        message: "MD5/SHA-1 are broken for security use; use SHA-256 or better",
        sinks: &[Sink {
            callees: &["crypto.createHash"],
            when: &[ArgStr(0, weak_hash_name)],
        }],
    },
    CallRule {
        id: "js/weak-cipher",
        language: JS,
        severity: Severity::High,
        cwe: 327,
        message: "Weak cipher, ECB mode or IV-less API; use aes-256-gcm with crypto.createCipheriv",
        sinks: &[
            Sink {
                callees: &["crypto.createCipheriv", "crypto.createDecipheriv"],
                when: &[ArgStr(0, weak_cipher_name)],
            },
            Sink {
                callees: &["crypto.createCipher", "crypto.createDecipher"],
                when: &[],
            },
        ],
    },
    CallRule {
        id: "js/ssrf",
        language: JS,
        severity: Severity::Medium,
        cwe: 918,
        message: "Request URL host comes from a runtime value; validate it against an allowlist",
        sinks: &[Sink {
            callees: &[
                "fetch",
                "node-fetch",
                "axios",
                "axios.get",
                "axios.post",
                "axios.put",
                "axios.patch",
                "axios.delete",
                "axios.head",
                "got",
                "got.get",
                "got.post",
                "http.get",
                "http.request",
                "https.get",
                "https.request",
                "superagent.get",
                "superagent.post",
            ],
            when: &[ArgHostDynamic(0)],
        }],
    },
    CallRule {
        id: "js/path-traversal",
        language: JS,
        severity: Severity::High,
        cwe: 22,
        message: "File path built from request data; resolve it and check it stays inside the allowed directory",
        sinks: &[Sink {
            callees: &["fs.*", "fs/promises.*", "res.sendFile", "res.download"],
            when: &[Mentions(REQUEST_DATA)],
        }],
    },
    CallRule {
        id: "js/unsafe-deserialization",
        language: JS,
        severity: Severity::Critical,
        cwe: 502,
        message: "This deserializer can run code embedded in the data; use JSON.parse",
        sinks: &[Sink {
            callees: &[
                "node-serialize.unserialize",
                "serialize-to-js.deserialize",
                "funcster.deepDeserialize",
            ],
            when: &[],
        }],
    },
];

static NODE_RULES: &[NodeRule] = &[
    NodeRule {
        id: "js/xss",
        language: JS,
        severity: Severity::High,
        cwe: 79,
        message: "Unescaped value written as HTML; use textContent, escape it, or sanitize with DOMPurify",
        sinks: &[
            Sink {
                callees: &["*.insertAdjacentHTML"],
                when: &[ArgDynamic(1), NotMentions(SANITIZERS)],
            },
            Sink {
                callees: &["document.write", "document.writeln", "*.html"],
                when: &[ArgDynamic(0), NotMentions(SANITIZERS)],
            },
            Sink {
                callees: &[
                    "res.send",
                    "res.write",
                    "res.end",
                    "res.status().send",
                    "res.status().end",
                    "response.send",
                    "response.write",
                    "response.status().send",
                ],
                when: &[
                    // An object or array is sent as JSON.
                    ArgNotKind(0, &["object", "array"]),
                    Mentions(REQUEST_DATA),
                    NotMentions(SANITIZERS),
                    // JSON responses are not parsed as HTML.
                    NotMentions(&["JSON.stringify"]),
                ],
            },
        ],
        nodes: html_sink,
    },
    NodeRule {
        id: "js/tls-verify-disabled",
        language: JS,
        severity: Severity::High,
        cwe: 295,
        message: "TLS certificate verification is disabled; connections can be intercepted",
        sinks: &[],
        nodes: tls_disabled,
    },
    NodeRule {
        id: "js/open-redirect",
        language: JS,
        severity: Severity::Medium,
        cwe: 601,
        message: "Redirect target comes from user input; allow only relative paths or known hosts",
        sinks: &[
            Sink {
                callees: &["res.redirect", "response.redirect", "ctx.redirect"],
                when: &[Mentions(REQUEST_DATA)],
            },
            Sink {
                callees: &[
                    "location.assign",
                    "location.replace",
                    "window.location.assign",
                    "window.location.replace",
                    "document.location.assign",
                    "window.open",
                ],
                when: &[Mentions(CLIENT_URL_DATA)],
            },
        ],
        nodes: location_assignment,
    },
];

fn mentions_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

/// A value that may carry markup: not fixed in the source, not sanitized.
fn unsafe_html(ctx: &FileContext<'_>, value: Node<'_>) -> bool {
    !ctx.classify(value).is_static() && !mentions_any(ctx.text(value), SANITIZERS)
}

/// `el.innerHTML = value` and `dangerouslySetInnerHTML={{ __html: value }}`.
fn html_sink(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => {
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            left.kind() == "member_expression"
                && left
                    .child_by_field_name("property")
                    .is_some_and(|p| matches!(ctx.text(p), "innerHTML" | "outerHTML"))
                && unsafe_html(ctx, right)
        }
        "jsx_attribute" => {
            let parts = named_children(node);
            let is_dangerous = parts
                .first()
                .is_some_and(|n| ctx.text(*n) == "dangerouslySetInnerHTML");
            let object = parts.get(1).and_then(|v| {
                named_children(*v)
                    .into_iter()
                    .find(|c| c.kind() == "object")
            });
            is_dangerous
                && object.is_some_and(|o| {
                    properties(o, ctx.source)
                        .iter()
                        .any(|(k, v)| k == "__html" && unsafe_html(ctx, *v))
                })
        }
        _ => false,
    }
}

/// `{ rejectUnauthorized: false }` and `NODE_TLS_REJECT_UNAUTHORIZED = "0"`.
fn tls_disabled(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    match node.kind() {
        "pair" => {
            let key = node.child_by_field_name("key").map(|k| ctx.text(k));
            let value = node.child_by_field_name("value").map(|v| v.kind());
            key.map(|k| k.trim_matches(['"', '\''])) == Some("rejectUnauthorized")
                && value == Some("false")
        }
        "assignment_expression" => {
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            ctx.text(left) == "process.env.NODE_TLS_REJECT_UNAUTHORIZED"
                && (ctx.classify(right) == StrExpr::Literal("0".into()) || ctx.text(right) == "0")
        }
        _ => false,
    }
}

const LOCATION_TARGETS: &[&str] = &[
    "location",
    "location.href",
    "window.location",
    "window.location.href",
    "document.location",
    "document.location.href",
];

/// `window.location.href = <value read from the URL or referrer>`.
fn location_assignment(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    if node.kind() != "assignment_expression" {
        return false;
    }
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return false;
    };
    LOCATION_TARGETS.contains(&ctx.text(left)) && mentions_any(ctx.text(right), CLIENT_URL_DATA)
}
