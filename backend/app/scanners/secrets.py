"""Secret detection (FR-06): regex patterns + entropy for generic tokens.

Full secret values are NEVER stored: evidence is masked at detection time.
"""
from __future__ import annotations

import re

from .common import make_finding, mask_evidence, mask_secret, shannon_entropy

# (pattern, title, severity)
PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key committed to source code", "critical"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID exposed", "critical"),
    (re.compile(r"\baws_secret_access_key\s*[:=]\s*['\"][^'\"]{20,}['\"]", re.I), "AWS secret access key exposed", "critical"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"), "OpenAI-style API key (sk-…) exposed", "high"),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "GitHub personal access token exposed", "high"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token exposed", "high"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "Google API key exposed", "high"),
    (re.compile(r"(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql)://[^:\s'\"]+:[^@\s'\"]+@", re.I),
     "Database connection string with embedded password", "critical"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "Hardcoded JWT token", "medium"),
]

ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|client[_-]?secret)"
    r"\s*[:=]\s*['\"]([^'\"]{8,})['\"]"
)
PLACEHOLDERS = ("example", "changeme", "your-", "your_", "xxx", "placeholder", "dummy",
                "test", "sample", "todo", "none", "null", "os.environ", "process.env")


def _looks_placeholder(value: str) -> bool:
    low = value.lower()
    return any(p in low for p in PLACEHOLDERS)


def scan_text(rel_path: str, text: str) -> list[dict]:
    findings: list[dict] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*")):
            continue
        for pattern, title, severity in PATTERNS:
            m = pattern.search(line)
            if m:
                secret = m.group(0)
                findings.append(make_finding(
                    title=title, vuln_type="secret_exposed", severity=severity,
                    confidence="high",
                    description="A credential-like value is hardcoded in source code. "
                                "Anyone with access to this code can use it.",
                    affected_file=rel_path, affected_line=idx,
                    evidence=mask_evidence(line.strip(), [secret]),
                    remediation="Remove the secret from code, rotate it immediately, and load it "
                                "from an environment variable or secrets manager.",
                    scanner_name="vibeguard-secrets",
                ))
                break
        else:
            m = ASSIGNMENT_RE.search(line)
            if m:
                value = m.group(2)
                if _looks_placeholder(value):
                    continue
                # High-entropy or plainly long assigned values count as secrets.
                if shannon_entropy(value) >= 3.2 or len(value) >= 16:
                    findings.append(make_finding(
                        title=f"Hardcoded credential assigned to '{m.group(1)}'",
                        vuln_type="secret_exposed", severity="high", confidence="medium",
                        description="A password/token-like value is assigned directly in code "
                                    f"(masked: {mask_secret(value)}).",
                        affected_file=rel_path, affected_line=idx,
                        evidence=mask_evidence(line.strip(), [value]),
                        remediation="Move this value to an environment variable and rotate it — "
                                    "treat anything committed to a repo as compromised.",
                        scanner_name="vibeguard-secrets",
                    ))
    return findings
