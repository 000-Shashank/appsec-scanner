"""Static-analysis rule sets: secret patterns and dangerous code patterns."""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Severity


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    pattern: re.Pattern
    description: str
    recommendation: str
    languages: tuple = ()          # empty => all files
    confidence: float = 0.6


def _c(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


# --- secret detection ----------------------------------------------------
SECRET_RULES: list[Rule] = [
    Rule("secret.aws_key", "AWS access key id", "secret", Severity.CRITICAL,
         re.compile(r"AKIA[0-9A-Z]{16}"),
         "A hardcoded AWS access key id was found.",
         "Rotate the key immediately and load credentials from env/secret manager.",
         confidence=0.9),
    Rule("secret.aws_secret", "AWS secret access key", "secret", Severity.CRITICAL,
         _c(r"aws_secret_access_key\s*[=:]\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
         "A hardcoded AWS secret access key was found.",
         "Rotate the key and move it to a secret store.", confidence=0.85),
    Rule("secret.github_pat", "GitHub token", "secret", Severity.CRITICAL,
         re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
         "A GitHub personal access / app token was found in source.",
         "Revoke the token in GitHub settings and use encrypted CI secrets.",
         confidence=0.9),
    Rule("secret.google_api", "Google API key", "secret", Severity.HIGH,
         re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
         "A Google API key was found in source.",
         "Restrict/rotate the key; store it outside the repo.", confidence=0.85),
    Rule("secret.slack", "Slack token", "secret", Severity.HIGH,
         re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
         "A Slack token was found in source.",
         "Revoke the token and use a secret manager.", confidence=0.85),
    Rule("secret.private_key", "Private key block", "secret", Severity.CRITICAL,
         _c(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
         "A private key block is committed to the repository.",
         "Remove the key from history (git filter-repo) and rotate it.",
         confidence=0.95),
    Rule("secret.generic_assign", "Hardcoded credential", "secret", Severity.HIGH,
         _c(r"(password|passwd|pwd|secret|api[_-]?key|token|access[_-]?key)"
            r"\s*[=:]\s*['\"][^'\"]{8,}['\"]"),
         "A credential-like value is assigned inline in source.",
         "Load secrets from environment variables or a secret manager, not literals.",
         confidence=0.45),
    Rule("secret.jwt", "Hardcoded JWT", "secret", Severity.MEDIUM,
         re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
         "A JSON Web Token literal was found in source.",
         "Do not commit tokens; issue them at runtime.", confidence=0.6),
]

# --- dangerous code patterns --------------------------------------------
CODE_RULES: list[Rule] = [
    # Python
    Rule("py.eval_exec", "Use of eval/exec", "eval", Severity.HIGH,
         _c(r"\b(eval|exec)\s*\("),
         "eval/exec can execute attacker-controlled code.",
         "Avoid eval/exec; use ast.literal_eval or explicit dispatch.",
         languages=("py",), confidence=0.55),
    Rule("py.subprocess_shell", "Shell command injection risk", "command_injection",
         Severity.HIGH,
         _c(r"(subprocess\.(call|run|Popen|check_output)\([^)]*shell\s*=\s*True|os\.system\()"),
         "Spawning a shell with interpolated input enables command injection.",
         "Pass argument lists (shell=False) and never interpolate user input.",
         languages=("py",), confidence=0.55),
    Rule("py.yaml_load", "Unsafe yaml.load", "deserialization", Severity.MEDIUM,
         _c(r"yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)"),
         "yaml.load without SafeLoader can instantiate arbitrary objects.",
         "Use yaml.safe_load().", languages=("py",), confidence=0.7),
    Rule("py.pickle", "Untrusted pickle deserialization", "deserialization",
         Severity.MEDIUM, _c(r"pickle\.loads?\s*\("),
         "Unpickling untrusted data can execute arbitrary code.",
         "Use JSON or a safe schema for untrusted input.", languages=("py",),
         confidence=0.4),
    Rule("py.sql_fstring", "SQL built via string formatting", "sqli", Severity.HIGH,
         _c(r"(execute|executemany)\s*\(\s*(f['\"]|['\"].*%|['\"].*\+|.*\.format\()"),
         "SQL assembled with f-strings/%/format/concat is injectable.",
         "Use parameterised queries (placeholders + params tuple).",
         languages=("py",), confidence=0.5),
    Rule("py.flask_debug", "Flask debug mode enabled", "headers", Severity.MEDIUM,
         _c(r"app\.run\([^)]*debug\s*=\s*True"),
         "Flask debug mode exposes the Werkzeug console (RCE) in production.",
         "Disable debug in production; gate behind an env flag.",
         languages=("py",), confidence=0.7),
    Rule("py.md5", "Weak hashing algorithm", "weak_crypto", Severity.LOW,
         _c(r"hashlib\.(md5|sha1)\s*\("),
         "MD5/SHA1 are unsuitable for passwords or integrity guarantees.",
         "Use SHA-256+ for integrity and bcrypt/argon2 for passwords.",
         languages=("py",), confidence=0.5),
    Rule("py.verify_false", "TLS verification disabled", "weak_crypto", Severity.MEDIUM,
         _c(r"verify\s*=\s*False"),
         "Disabling TLS verification enables man-in-the-middle attacks.",
         "Keep certificate verification enabled.", languages=("py",), confidence=0.55),

    # JS / TS
    Rule("js.eval", "Use of eval()", "eval", Severity.HIGH,
         _c(r"\beval\s*\("),
         "eval executes arbitrary strings as code.",
         "Remove eval; parse data explicitly.", languages=("js", "ts", "jsx", "tsx"),
         confidence=0.5),
    Rule("js.innerhtml", "Assignment to innerHTML", "xss", Severity.MEDIUM,
         _c(r"\.innerHTML\s*=\s*"),
         "Writing unsanitised data to innerHTML enables DOM XSS.",
         "Use textContent, or sanitise with DOMPurify before insertion.",
         languages=("js", "ts", "jsx", "tsx"), confidence=0.4),
    Rule("js.dangerously", "React dangerouslySetInnerHTML", "xss", Severity.MEDIUM,
         _c(r"dangerouslySetInnerHTML"),
         "dangerouslySetInnerHTML bypasses React's escaping.",
         "Avoid it; if required, sanitise input with DOMPurify.",
         languages=("js", "ts", "jsx", "tsx"), confidence=0.45),
    Rule("js.child_process", "Shell exec in Node", "command_injection", Severity.HIGH,
         _c(r"child_process\.(exec|execSync)\s*\("),
         "child_process.exec runs a shell; interpolated input is injectable.",
         "Use execFile/spawn with an argument array.",
         languages=("js", "ts"), confidence=0.5),
    Rule("js.sql_concat", "SQL string concatenation", "sqli", Severity.HIGH,
         _c(r"(query|execute)\s*\(\s*[`'\"].*\$\{|(query|execute)\s*\(\s*[`'\"].*['\"]\s*\+"),
         "SQL built via template literals / concatenation is injectable.",
         "Use parameterised queries ($1 placeholders or an ORM).",
         languages=("js", "ts"), confidence=0.45),

    # generic
    Rule("gen.todo_sec", "Security TODO/FIXME", "headers", Severity.INFO,
         _c(r"(TODO|FIXME|HACK|XXX).{0,40}(secur|auth|vuln|inject|sanit)"),
         "A security-related TODO indicates a known unresolved risk.",
         "Track and resolve the item before release.", confidence=0.3),
    Rule("gen.http_url", "Hardcoded plaintext HTTP endpoint", "weak_crypto", Severity.LOW,
         _c(r"['\"]http://(?!localhost|127\.0\.0\.1)[a-z0-9.\-]+"),
         "A plaintext http:// endpoint may transmit data without encryption.",
         "Use https:// for external endpoints.", confidence=0.3),
]

ALL_RULES = SECRET_RULES + CODE_RULES

# Entropy helper for reducing generic-secret false positives.
PLACEHOLDER_HINTS = re.compile(
    r"(example|placeholder|dummy|test|xxxx|changeme|your[_-]?|<.*>|\{\{|env\[|process\.env|os\.environ|getenv)",
    re.IGNORECASE,
)
