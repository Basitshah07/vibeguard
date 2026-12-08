"""Shared helpers: normalized finding format (FR-09/FR-10) + secret masking."""
from __future__ import annotations

import math
import re
from collections import Counter

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# FR-10 score formula (documented in README):
#   score = max(0, 100 - sum(deduction(severity) * confidence_factor))
#   deductions: critical 25, high 10, medium 4, low 1, info 0
#   confidence factor: high 1.0, medium 0.8, low 0.5
DEDUCTIONS = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.8, "low": 0.5}


def make_finding(*, title: str, vuln_type: str, severity: str, confidence: str = "medium",
                 description: str = "", affected_file: str | None = None,
                 affected_line: int | None = None, evidence: str | None = None,
                 remediation: str | None = None, scanner_name: str = "vibeguard",
                 identifier: str | None = None) -> dict:
    """One normalized finding dict — the single format every engine emits."""
    return {
        "vulnerability_title": title,
        "vulnerability_type": vuln_type,
        "severity": severity,
        "confidence": confidence,
        "description": description,
        "affected_file": affected_file,
        "affected_line": affected_line,
        "evidence": evidence,
        "remediation": remediation,
        "scanner_name": scanner_name,
        "vulnerability_identifier": identifier,
    }


def fingerprint(finding: dict) -> str:
    """Stable identity for scan comparison (FR-13): type + title + file."""
    return "|".join([
        str(finding.get("vulnerability_type", "")),
        str(finding.get("vulnerability_title", "")).lower(),
        str(finding.get("affected_file") or ""),
    ])


def mask_secret(value: str) -> str:
    """Mask a secret, FR-06 style: keep a prefix hint + last 4 chars only."""
    v = value.strip().strip("\"'")
    if len(v) <= 8:
        return "****"
    prefix = v[:3] if re.match(r"^[A-Za-z]{2,3}[-_]", v) else v[:2]
    return f"{prefix}-****-****-{v[-4:]}"


def mask_evidence(text: str, secret_values: list[str]) -> str:
    out = text
    for s in secret_values:
        if s and len(s) >= 6:
            out = out.replace(s, mask_secret(s))
    return out[:300]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def calculate_score(findings: list[dict]) -> int:
    """FR-10 security score — see formula above and in README."""
    total = 0.0
    for f in findings:
        sev = str(f.get("severity", "info")).lower()
        conf = str(f.get("confidence", "medium")).lower()
        total += DEDUCTIONS.get(sev, 0) * CONFIDENCE_FACTOR.get(conf, 0.8)
    return max(0, int(round(100 - total)))
