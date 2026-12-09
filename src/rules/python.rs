//! Python rules.

use tree_sitter::Node;

use super::call::{CallRule, Cond::*, NodeRule, Sink, weak_hash_name};
use super::hardcoded::{self, HardcodedSecret};
use super::random::{self, InsecureRandom};
use super::{FileContext, Rule};
use crate::enums::{Language, Severity};
use crate::lang::syntax::named_children;

pub(super) fn rules() -> Vec<&'static dyn Rule> {
    let mut rules: Vec<&'static dyn Rule> = CALL_RULES.iter().map(|r| r as &dyn Rule).collect();
    rules.extend([
        &HARDCODED_SECRET as &dyn Rule,
        &INSECURE_RANDOM,
        &CSRF_EXEMPT,
        &TLS_VERIFY_DISABLED,
    ]);
    rules
}

const PY: Language = Language::Python;

static HARDCODED_SECRET: HardcodedSecret = HardcodedSecret {
    id: "py/hardcoded-secret",
    language: PY,
    bindings: hardcoded::PYTHON,
};

static INSECURE_RANDOM: InsecureRandom = InsecureRandom {
    id: "py/insecure-random",
    language: PY,
    sinks: &[Sink {
        callees: &[
            "random.random",
            "random.randint",
            "random.randrange",
            "random.choice",
            "random.choices",
            "random.getrandbits",
            "random.randbytes",
        ],
        when: &[],
    }],
    namers: random::PYTHON,
};

/// HTTP client calls that accept `verify=`.
const HTTP_CALLS: &[&str] = &[
    "requests.*",
    "httpx.*",
    "*.get",
    "*.post",
    "*.put",
    "*.patch",
    "*.delete",
    "*.head",
    "*.options",
    "*.request",
    "*.send",
];

/// Request data in Flask, Django and Starlette.
const REQUEST_DATA: &[&str] = &[
    "request.args",
    "request.form",
    "request.values",
    "request.files",
    "request.json",
    "request.view_args",
    "request.GET",
    "request.POST",
    "request.query_params",
    "request.path_params",
];

static CALL_RULES: &[CallRule] = &[
    CallRule {
        id: "py/no-eval",
        language: PY,
        severity: Severity::High,
        cwe: 95,
        message: "eval() called on a non-literal value; this can execute attacker-controlled code",
        sinks: &[Sink {
            callees: &["eval"],
            when: &[ArgDynamic(0)],
        }],
    },
    CallRule {
        id: "py/no-exec",
        language: PY,
        severity: Severity::High,
        cwe: 95,
        message: "exec()/compile() on a non-literal value; this can execute attacker-controlled code",
        sinks: &[Sink {
            callees: &["exec", "compile"],
            when: &[ArgDynamic(0)],
        }],
    },
    CallRule {
        id: "py/os-command",
        language: PY,
        severity: Severity::High,
        cwe: 78,
        message: "Shell command built from a non-literal value; pass an argument list to subprocess instead",
        sinks: &[Sink {
            callees: &[
                "os.system",
                "os.popen",
                "subprocess.getoutput",
                "subprocess.getstatusoutput",
                "commands.getoutput",
                "commands.getstatusoutput",
            ],
            when: &[ArgDynamic(0)],
        }],
    },
    CallRule {
        id: "py/subprocess-shell",
        language: PY,
        severity: Severity::High,
        cwe: 78,
        message: "subprocess with shell=True on a non-literal command; pass an argument list without shell=True",
        sinks: &[Sink {
            callees: &[
                "subprocess.run",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
                "subprocess.Popen",
            ],
            when: &[Kwarg("shell", "True"), ArgDynamic(0)],
        }],
    },
    CallRule {
        id: "py/sql-injection",
        language: PY,
        severity: Severity::High,
        cwe: 89,
        message: "SQL built with string formatting; use query parameters instead",
        sinks: &[Sink {
            callees: &[
                "*.execute",
                "*.executemany",
                "*.executescript",
                "*.raw",
                "*.read_sql",
                "*.read_sql_query",
                "sqlalchemy.text",
            ],
            when: &[ArgSql(0)],
        }],
    },
    CallRule {
        id: "py/unsafe-deserialization",
        language: PY,
        severity: Severity::High,
        cwe: 502,
        message: "Deserializing with a format that can run code; use JSON or yaml.safe_load for untrusted data",
        sinks: &[
            Sink {
                callees: &[
                    "pickle.load",
                    "pickle.loads",
                    "_pickle.load",
                    "_pickle.loads",
                    "cPickle.load",
                    "cPickle.loads",
                    "dill.load",
                    "dill.loads",
                    "marshal.load",
                    "marshal.loads",
                    "shelve.open",
                    "jsonpickle.decode",
                    "pandas.read_pickle",
                    "yaml.unsafe_load",
                ],
                when: &[],
            },
            Sink {
                callees: &["yaml.load", "yaml.load_all"],
                when: &[NotMentions(&["SafeLoader", "CSafeLoader", "BaseLoader"])],
            },
        ],
    },
    CallRule {
        id: "py/weak-hash",
        language: PY,
        severity: Severity::Medium,
        cwe: 328,
        message: "MD5/SHA-1 are broken for security use; use SHA-256 or better, or pass usedforsecurity=False",
        sinks: &[
            Sink {
                callees: &[
                    "hashlib.md5",
                    "hashlib.sha1",
                    "Crypto.Hash.MD5.new",
                    "Crypto.Hash.SHA1.new",
                ],
                when: &[NotMentions(&["usedforsecurity=False"])],
            },
            Sink {
                callees: &["hashlib.new"],
                when: &[
                    ArgStr(0, weak_hash_name),
                    NotMentions(&["usedforsecurity=False"]),
                ],
            },
        ],
    },
    CallRule {
        id: "py/weak-cipher",
        language: PY,
        severity: Severity::High,
        cwe: 327,
        message: "Weak cipher or ECB mode; use AES-GCM or ChaCha20-Poly1305",
        sinks: &[
            Sink {
                callees: &[
                    "Crypto.Cipher.DES.new",
                    "Crypto.Cipher.DES3.new",
                    "Crypto.Cipher.ARC2.new",
                    "Crypto.Cipher.ARC4.new",
                    "Crypto.Cipher.Blowfish.new",
                    "Cryptodome.Cipher.DES.new",
                    "Cryptodome.Cipher.ARC4.new",
                    "Cryptodome.Cipher.Blowfish.new",
                    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
                    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
                    "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish",
                    "cryptography.hazmat.primitives.ciphers.modes.ECB",
                ],
                when: &[],
            },
            Sink {
                callees: &["Crypto.Cipher.AES.new", "Cryptodome.Cipher.AES.new"],
                when: &[Mentions(&["MODE_ECB"])],
            },
        ],
    },
    CallRule {
        id: "py/ssrf",
        language: PY,
        severity: Severity::Medium,
        cwe: 918,
        message: "Request URL host comes from a runtime value; validate it against an allowlist",
        sinks: &[
            Sink {
                callees: &[
                    "requests.get",
                    "requests.post",
                    "requests.put",
                    "requests.patch",
                    "requests.delete",
                    "requests.head",
                    "httpx.get",
                    "httpx.post",
                    "urllib.request.urlopen",
                    "urllib.request.Request",
                ],
                when: &[ArgHostDynamic(0)],
            },
            Sink {
                callees: &["requests.request", "httpx.request"],
                when: &[ArgHostDynamic(1)],
            },
        ],
    },
    CallRule {
        id: "py/path-traversal",
        language: PY,
        severity: Severity::High,
        cwe: 22,
        message: "File path built from request data; resolve it and check it stays inside the allowed directory",
        sinks: &[Sink {
            callees: &[
                "open",
                "io.open",
                "os.open",
                "flask.send_file",
                "pathlib.Path",
            ],
            when: &[Mentions(REQUEST_DATA)],
        }],
    },
    CallRule {
        id: "py/tempfile-mktemp",
        language: PY,
        severity: Severity::Medium,
        cwe: 377,
        message: "tempfile.mktemp() is race-prone; use mkstemp() or NamedTemporaryFile()",
        sinks: &[Sink {
            callees: &["tempfile.mktemp", "os.tempnam", "os.tmpnam"],
            when: &[],
        }],
    },
    CallRule {
        id: "py/flask-debug",
        language: PY,
        severity: Severity::High,
        cwe: 489,
        message: "Debug mode exposes an interactive debugger that runs arbitrary code; disable it outside development",
        sinks: &[Sink {
            callees: &["*.run", "!asyncio.run", "!trio.run", "!anyio.run"],
            when: &[Kwarg("debug", "True")],
        }],
    },
    CallRule {
        id: "py/xss",
        language: PY,
        severity: Severity::Medium,
        cwe: 79,
        message: "HTML escaping bypassed for a non-literal value; let the template engine escape it",
        sinks: &[
            Sink {
                callees: &[
                    "django.utils.safestring.mark_safe",
                    "markupsafe.Markup",
                    "flask.Markup",
                    "jinja2.Markup",
                ],
                when: &[ArgDynamic(0)],
            },
            Sink {
                callees: &["jinja2.Environment"],
                when: &[Kwarg("autoescape", "False")],
            },
        ],
    },
    CallRule {
        id: "py/jwt-no-verify",
        language: PY,
        severity: Severity::High,
        cwe: 347,
        message: "JWT decoded without verifying its signature; anyone can forge the claims",
        sinks: &[Sink {
            callees: &["jwt.decode"],
            when: &[Contains(&[
                "verify=False",
                "\"verify_signature\":False",
                "'verify_signature':False",
            ])],
        }],
    },
];

static CSRF_EXEMPT: NodeRule = NodeRule {
    id: "py/csrf-exempt",
    language: PY,
    severity: Severity::Medium,
    cwe: 352,
    message: "CSRF protection disabled for this view; state-changing requests can be forged",
    // `csrf_exempt(view)` in a URL list.
    sinks: &[Sink {
        callees: &["django.views.decorators.csrf.csrf_exempt"],
        when: &[],
    }],
    nodes: csrf_exempt_decorator,
};

static TLS_VERIFY_DISABLED: NodeRule = NodeRule {
    id: "py/tls-verify-disabled",
    language: PY,
    severity: Severity::High,
    cwe: 295,
    message: "TLS certificate verification is disabled; connections can be intercepted",
    sinks: &[
        Sink {
            callees: HTTP_CALLS,
            when: &[Kwarg("verify", "False")],
        },
        Sink {
            callees: &["ssl._create_unverified_context"],
            when: &[],
        },
    ],
    nodes: tls_disabled,
};

/// `session.verify = False`, `ctx.check_hostname = False`, and any use of
/// `ssl.CERT_NONE` (`ctx.verify_mode = ...`, `cert_reqs=...`).
fn tls_disabled(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    match node.kind() {
        "assignment" => {
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            let attr = left.child_by_field_name("attribute").map(|a| ctx.text(a));
            left.kind() == "attribute"
                && matches!(attr, Some("verify" | "check_hostname"))
                && right.kind() == "false"
        }
        "attribute" => ctx.text(node).ends_with(".CERT_NONE"),
        _ => false,
    }
}

/// `@csrf_exempt`, `@method_decorator(csrf_exempt, ...)` (Django) and
/// `@csrf.exempt` (Flask-WTF).
fn csrf_exempt_decorator(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    if node.kind() != "decorator" {
        return false;
    }
    // The decorator's expression; a trailing comment is a sibling.
    let Some(expr) = named_children(node).into_iter().next() else {
        return false;
    };
    let text = ctx.text(expr);
    text.contains("csrf_exempt") || text.contains("csrf.exempt")
}
