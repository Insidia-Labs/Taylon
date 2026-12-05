//! Java rules.

use tree_sitter::Node;

use super::call::{CallRule, Cond::*, NodeRule, Sink, weak_cipher_name, weak_hash_name};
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
        &TLS_VERIFY_DISABLED,
    ]);
    rules
}

const JAVA: Language = Language::Java;

/// Servlet request data.
const REQUEST_DATA: &[&str] = &[
    "getParameter(",
    "getParameterValues(",
    "getHeader(",
    "getQueryString(",
    "getPathInfo(",
    "getRequestURI(",
    "getCookies(",
];

/// Calls that encode or sanitize a value for HTML.
const HTML_ENCODERS: &[&str] = &["Encode.for", "escape", "Escape", "sanitize", "Sanitizer"];

/// Settings that turn off DTDs or external entities in a JAXP factory.
const XXE_HARDENING: &[&str] = &[
    "disallow-doctype-decl",
    "external-general-entities",
    "FEATURE_SECURE_PROCESSING",
    "ACCESS_EXTERNAL_DTD",
    "SUPPORT_DTD",
    "IS_SUPPORTING_EXTERNAL_ENTITIES",
    "setExpandEntityReferences(false)",
];

fn is_shell(program: &str) -> bool {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    matches!(
        name.to_ascii_lowercase().as_str(),
        "sh" | "bash" | "zsh" | "ksh" | "dash" | "cmd" | "cmd.exe" | "powershell" | "pwsh"
    )
}

static HARDCODED_SECRET: HardcodedSecret = HardcodedSecret {
    id: "java/hardcoded-secret",
    language: JAVA,
    bindings: hardcoded::JAVA,
};

static INSECURE_RANDOM: InsecureRandom = InsecureRandom {
    id: "java/insecure-random",
    language: JAVA,
    sinks: &[Sink {
        callees: &[
            "new Random",
            "Math.random",
            "RandomStringUtils.random",
            "RandomStringUtils.randomAlphanumeric",
            "RandomStringUtils.randomAlphabetic",
            "RandomStringUtils.randomNumeric",
        ],
        when: &[],
    }],
    namers: random::JAVA,
};

static CALL_RULES: &[CallRule] = &[
    CallRule {
        id: "java/command-injection",
        language: JAVA,
        severity: Severity::High,
        cwe: 78,
        message: "OS command built from a non-literal value; pass a fixed program and an argument array",
        sinks: &[
            Sink {
                callees: &["Runtime.getRuntime().exec", "*.exec"],
                when: &[ArgDynamic(0)],
            },
            Sink {
                callees: &["new ProcessBuilder"],
                when: &[ArgStr(0, is_shell), AnyArgDynamic],
            },
        ],
    },
    CallRule {
        id: "java/sql-injection",
        language: JAVA,
        severity: Severity::High,
        cwe: 89,
        message: "SQL built with string concatenation or String.format; use a PreparedStatement with parameters",
        sinks: &[Sink {
            callees: &[
                "*.executeQuery",
                "*.executeUpdate",
                "*.execute",
                "*.addBatch",
                "*.prepareStatement",
                "*.prepareCall",
                "*.createQuery",
                "*.createNativeQuery",
                "*.createSQLQuery",
                "*.query",
                "*.queryForList",
                "*.queryForObject",
                "*.queryForMap",
                "*.update",
                "*.batchUpdate",
            ],
            when: &[ArgBuilt(0)],
        }],
    },
    CallRule {
        id: "java/unsafe-deserialization",
        language: JAVA,
        severity: Severity::High,
        cwe: 502,
        message: "Deserializing untrusted data can run code; use a data format like JSON without polymorphic typing",
        sinks: &[
            Sink {
                callees: &[
                    "new ObjectInputStream",
                    "new XMLDecoder",
                    "*.enableDefaultTyping",
                    "*.fromXML",
                ],
                when: &[],
            },
            Sink {
                callees: &["new Yaml"],
                when: &[NotMentions(&["SafeConstructor"])],
            },
        ],
    },
    CallRule {
        id: "java/xxe",
        language: JAVA,
        severity: Severity::High,
        cwe: 611,
        message: "XML parser factory used without disabling DTDs/external entities; set disallow-doctype-decl",
        sinks: &[Sink {
            callees: &[
                "DocumentBuilderFactory.newInstance",
                "SAXParserFactory.newInstance",
                "XMLInputFactory.newInstance",
                "XMLInputFactory.newFactory",
                "TransformerFactory.newInstance",
                "SchemaFactory.newInstance",
                "new SAXReader",
                "new SAXBuilder",
            ],
            when: &[ScopeLacks(XXE_HARDENING)],
        }],
    },
    CallRule {
        id: "java/weak-hash",
        language: JAVA,
        severity: Severity::Medium,
        cwe: 328,
        message: "MD5/SHA-1 are broken for security use; use SHA-256 or better",
        sinks: &[
            Sink {
                callees: &["MessageDigest.getInstance"],
                when: &[ArgStr(0, weak_hash_name)],
            },
            Sink {
                callees: &[
                    "DigestUtils.md5",
                    "DigestUtils.md5Hex",
                    "DigestUtils.sha1",
                    "DigestUtils.sha1Hex",
                    "DigestUtils.shaHex",
                    "Hashing.md5",
                    "Hashing.sha1",
                ],
                when: &[],
            },
        ],
    },
    CallRule {
        id: "java/weak-cipher",
        language: JAVA,
        severity: Severity::High,
        cwe: 327,
        message: "Weak cipher or ECB mode (a bare \"AES\" means ECB); use AES/GCM/NoPadding",
        sinks: &[
            Sink {
                callees: &["Cipher.getInstance"],
                when: &[ArgStr(0, weak_cipher_name)],
            },
            Sink {
                callees: &["new DESKeySpec", "new DESedeKeySpec"],
                when: &[],
            },
        ],
    },
    CallRule {
        id: "java/ssrf",
        language: JAVA,
        severity: Severity::Medium,
        cwe: 918,
        message: "Request URL host comes from a runtime value; validate it against an allowlist",
        sinks: &[Sink {
            callees: &[
                "new URL",
                "new URI",
                "URI.create",
                "*.getForObject",
                "*.getForEntity",
                "*.postForObject",
                "*.postForEntity",
                "*.exchange",
            ],
            when: &[ArgHostDynamic(0)],
        }],
    },
    CallRule {
        id: "java/path-traversal",
        language: JAVA,
        severity: Severity::High,
        cwe: 22,
        message: "File path built from request data; normalize it and check it stays inside the allowed directory",
        sinks: &[Sink {
            callees: &[
                "new File",
                "new FileInputStream",
                "new FileOutputStream",
                "new FileReader",
                "new FileWriter",
                "Paths.get",
                "Path.of",
            ],
            when: &[Mentions(REQUEST_DATA)],
        }],
    },
    CallRule {
        id: "java/xss",
        language: JAVA,
        severity: Severity::High,
        cwe: 79,
        message: "Request data written to the response without HTML encoding; use Encode.forHtml or a template engine",
        sinks: &[Sink {
            callees: &[
                "*.getWriter().print",
                "*.getWriter().println",
                "*.getWriter().write",
                "*.getWriter().append",
                "*.getOutputStream().print",
                "*.getOutputStream().println",
            ],
            when: &[Mentions(REQUEST_DATA), NotMentions(HTML_ENCODERS)],
        }],
    },
    CallRule {
        id: "java/csrf-disabled",
        language: JAVA,
        severity: Severity::Medium,
        cwe: 352,
        message: "Spring Security CSRF protection disabled; keep it on for any cookie-authenticated endpoint",
        sinks: &[
            Sink {
                callees: &["*.csrf().disable"],
                when: &[],
            },
            Sink {
                callees: &["*.csrf"],
                when: &[Contains(&["disable"])],
            },
        ],
    },
    CallRule {
        id: "java/script-injection",
        language: JAVA,
        severity: Severity::High,
        cwe: 94,
        message: "Script or expression evaluated from a non-literal string; this can execute attacker-controlled code",
        sinks: &[
            Sink {
                callees: &[
                    "*.eval",
                    "*.parseExpression",
                    "Ognl.getValue",
                    "Ognl.parseExpression",
                ],
                when: &[ArgDynamic(0)],
            },
            Sink {
                callees: &["*.createValueExpression"],
                when: &[ArgDynamic(1)],
            },
        ],
    },
    CallRule {
        id: "java/cookie-insecure",
        language: JAVA,
        severity: Severity::Low,
        cwe: 614,
        message: "Cookie sent without the Secure or HttpOnly flag",
        sinks: &[Sink {
            callees: &["*.setSecure", "*.setHttpOnly"],
            when: &[ArgText(0, "false")],
        }],
    },
];

static TLS_VERIFY_DISABLED: NodeRule = NodeRule {
    id: "java/tls-verify-disabled",
    language: JAVA,
    severity: Severity::High,
    cwe: 295,
    message: "TLS certificate or hostname verification is disabled; connections can be intercepted",
    sinks: &[
        Sink {
            callees: &["*.setHostnameVerifier", "*.setDefaultHostnameVerifier"],
            when: &[Contains(&["->true", "{returntrue;}"])],
        },
        Sink {
            callees: &["new NoopHostnameVerifier"],
            when: &[],
        },
    ],
    nodes: trusts_everything,
};

/// An empty `checkServerTrusted`, a `verify` that returns true, or a
/// reference to a do-nothing hostname verifier.
fn trusts_everything(ctx: &FileContext<'_>, node: Node<'_>) -> bool {
    match node.kind() {
        "method_declaration" => {
            let name = node.child_by_field_name("name").map(|n| ctx.text(n));
            let Some(body) = node.child_by_field_name("body") else {
                return false;
            };
            let statements = named_children(body);
            match name {
                Some("checkServerTrusted") => statements.is_empty(),
                Some("verify") => {
                    statements.len() == 1
                        && ctx
                            .text(statements[0])
                            .split_whitespace()
                            .collect::<String>()
                            == "returntrue;"
                }
                _ => false,
            }
        }
        "field_access" => {
            let text = ctx.text(node);
            text.ends_with("NoopHostnameVerifier.INSTANCE")
                || text.ends_with("ALLOW_ALL_HOSTNAME_VERIFIER")
        }
        _ => false,
    }
}
