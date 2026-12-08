"""Pattern-based static analysis (FR-05) for Python, JS, TS, Java, PHP, HTML.

Deterministic regex rules per language family. This is a lightweight built-in
engine — it flags well-known dangerous patterns, it is not a replacement for
a full data-flow analyzer (documented limitation).
"""
from __future__ import annotations

import re

from .common import make_finding

# Each rule: (regex, title, vuln_type, severity, confidence, description, remediation, languages)
# languages: set of extensions, or None = all text languages.
RULES: list[tuple] = [
    # --- SQL injection -------------------------------------------------------
    (re.compile(r"(execute|executemany|query|raw)\s*\([^)]*(\+|%|\.format\(|f\"|f'|`)"),
     "Possible SQL injection — query built with string formatting/concatenation",
     "sql_injection", "high", "medium",
     "SQL text appears to be built by formatting or concatenating values into the query string.",
     "Use parameterized queries / prepared statements with placeholders instead of string formatting.",
     None),
    (re.compile(r"\"SELECT[^\"]*\"\s*\+|\"INSERT[^\"]*\"\s*\+|'SELECT[^']*'\s*\+", re.I),
     "Possible SQL injection — SQL string concatenated with a variable",
     "sql_injection", "high", "medium",
     "A SQL statement is concatenated with other values, a classic injection pattern.",
     "Use parameterized queries with bound parameters.", None),
    (re.compile(r"\$\w+\s*=\s*\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)[^\"]*\$_(GET|POST|REQUEST)"),
     "SQL query built directly from request data (PHP)",
     "sql_injection", "critical", "high",
     "Request superglobal data flows into a SQL string in PHP code.",
     "Use PDO prepared statements with bound parameters.", {".php"}),
    # --- XSS ------------------------------------------------------------------
    (re.compile(r"\.innerHTML\s*=|document\.write\s*\("),
     "Possible XSS — unsanitized data written to the DOM",
     "xss", "high", "medium",
     "innerHTML / document.write with dynamic data can execute attacker-controlled markup.",
     "Use textContent, or sanitize HTML with a library such as DOMPurify.",
     {".js", ".ts", ".jsx", ".tsx", ".html"}),
    (re.compile(r"dangerouslySetInnerHTML"),
     "Possible XSS — dangerouslySetInnerHTML used",
     "xss", "high", "medium",
     "React's dangerouslySetInnerHTML bypasses React's built-in escaping.",
     "Render text normally; if HTML is required, sanitize it first (e.g. DOMPurify).",
     {".js", ".ts", ".jsx", ".tsx"}),
    (re.compile(r"echo\s+\$_(GET|POST|REQUEST|COOKIE)"),
     "Possible XSS — request data echoed without escaping (PHP)",
     "xss", "high", "high",
     "PHP echoes request data directly, allowing script injection.",
     "Escape output with htmlspecialchars(..., ENT_QUOTES, 'UTF-8').", {".php"}),
    (re.compile(r"\|\s*safe\b|autoescape\s*=\s*False|mark_safe\s*\("),
     "Template auto-escaping disabled / output marked safe",
     "xss", "medium", "medium",
     "Escaping is disabled for rendered output, which can enable XSS if data is user-controlled.",
     "Keep auto-escaping on; only mark content safe after sanitization.",
     {".py", ".html"}),
    # --- Command execution ------------------------------------------------------
    (re.compile(r"os\.system\s*\(|subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True|commands\.getoutput"),
     "Unsafe command execution — shell command from code",
     "command_execution", "high", "high",
     "Commands are executed through a shell; if any part is user-controlled this is remote code execution.",
     "Call the binary directly with an argument list (shell=False) and validate inputs.",
     {".py"}),
    (re.compile(r"\bchild_process\.exec\s*\(|\bexecSync\s*\("),
     "Unsafe command execution — child_process.exec",
     "command_execution", "high", "medium",
     "Shell command execution in Node.js; string-built commands can be injected.",
     "Use execFile/spawn with an argument array and validated inputs.",
     {".js", ".ts", ".jsx", ".tsx"}),
    (re.compile(r"\b(eval|exec)\s*\("),
     "Dangerous eval/exec usage",
     "command_execution", "high", "medium",
     "eval/exec executes code as data; with user input this is code injection.",
     "Replace eval with a safe parser (e.g. ast.literal_eval, JSON.parse) or a lookup table.",
     {".py", ".js", ".ts", ".jsx", ".tsx", ".php"}),
    (re.compile(r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\("),
     "Command execution via Runtime.exec / ProcessBuilder (Java)",
     "command_execution", "medium", "low",
     "Java code starts OS processes; unsanitized arguments can allow command injection.",
     "Pass arguments as separate array entries and allow-list commands.", {".java"}),
    # --- Weak crypto --------------------------------------------------------------
    (re.compile(r"hashlib\.(md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*\"(MD5|SHA1)\"|createHash\(\s*['\"](md5|sha1)['\"]|\bmd5\s*\(|\bsha1\s*\("),
     "Weak hash algorithm (MD5/SHA-1) used",
     "weak_crypto", "medium", "medium",
     "MD5 and SHA-1 are broken/fast hashes — unsuitable for passwords or integrity of sensitive data.",
     "Use bcrypt/argon2 for passwords and SHA-256+ for integrity checks.", None),
    (re.compile(r"DES|AES/ECB|\"ECB\"|'ECB'"),
     "Weak / outdated encryption (DES or AES-ECB)",
     "weak_crypto", "high", "low",
     "DES and ECB mode are considered insecure for modern applications.",
     "Use AES-GCM or ChaCha20-Poly1305 with a random nonce.", None),
    (re.compile(r"Math\.random\s*\(|random\.random\s*\(|random\.randint"),
     "Non-cryptographic random used — check it is not used for tokens/secrets",
     "weak_crypto", "low", "low",
     "Standard random generators are predictable; they must not generate tokens, OTPs or keys.",
     "Use secrets module (Python) / crypto.randomBytes (Node) for anything security-sensitive.",
     {".py", ".js", ".ts", ".jsx", ".tsx"}),
    # --- Insecure deserialization ---------------------------------------------------
    (re.compile(r"pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)"),
     "Insecure deserialization (pickle / unsafe yaml.load)",
     "insecure_deserialization", "high", "high",
     "Deserializing untrusted data with pickle or unsafe YAML can execute arbitrary code.",
     "Use safe formats (JSON) or yaml.safe_load; never unpickle untrusted data.", {".py"}),
    (re.compile(r"unserialize\s*\(\s*\$"),
     "Insecure deserialization — PHP unserialize on a variable",
     "insecure_deserialization", "high", "medium",
     "PHP unserialize on attacker-influenced data can lead to object injection.",
     "Use JSON for untrusted data, or allowed_classes restrictions.", {".php"}),
    # --- Insecure auth / misc ---------------------------------------------------------
    (re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true"),
     "TLS certificate verification disabled",
     "insecure_configuration", "high", "high",
     "Disabling certificate verification removes protection against man-in-the-middle attacks.",
     "Keep TLS verification enabled and fix the certificate problem instead.", None),
    (re.compile(r"app\.run\s*\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True"),
     "Debug mode enabled in code",
     "insecure_configuration", "medium", "medium",
     "Framework debug modes can expose stack traces, consoles and secrets in production.",
     "Disable debug in production; control it via environment, defaulting to off.", {".py"}),
    (re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]|allow_origins\s*=\s*\[?\s*['\"]\*['\"]"),
     "Permissive CORS — wildcard origin",
     "insecure_configuration", "medium", "medium",
     "A wildcard CORS origin lets any website call the API from a victim's browser.",
     "Allow-list only the origins your application actually serves.", None),
    (re.compile(r"password\s*==|password\s*===|==\s*password|timingSafeEqual.{0,5}(?!.*)|strcmp\s*\([^)]*pass", re.I),
     "Possible non-constant-time password comparison — review",
     "insecure_auth", "low", "low",
     "Comparing secrets with == can leak timing information (and often means passwords are stored in plain text).",
     "Store bcrypt/argon2 hashes and verify with the library's constant-time check.", None),
]

TEXT_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php", ".html", ".css"}


def scan_text(rel_path: str, text: str, extension: str) -> list[dict]:
    findings: list[dict] = []
    lines = text.splitlines()
    seen: set[tuple[int, str]] = set()
    for rule in RULES:
        pattern, title, vuln_type, severity, confidence, desc, remediation, langs = rule
        if langs is not None and extension not in langs:
            continue
        for idx, line in enumerate(lines, start=1):
            if (idx, title) in seen:
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*", "/*")):
                continue
            if pattern.search(line):
                seen.add((idx, title))
                findings.append(make_finding(
                    title=title, vuln_type=vuln_type, severity=severity, confidence=confidence,
                    description=desc, affected_file=rel_path, affected_line=idx,
                    evidence=line.strip()[:300], remediation=remediation,
                    scanner_name="vibeguard-code",
                ))
    return findings
