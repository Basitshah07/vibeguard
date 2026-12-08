"""Dependency vulnerability detection (FR-07) via the OSV API.

Manifests parsed: package.json / package-lock.json, requirements.txt,
pyproject.toml (simple name==/>= extraction), pom.xml, composer.json.
OSV (https://api.osv.dev/v1/query) is queried per package. If the network is
unavailable, NO vulnerabilities are invented — the caller records a coverage
limitation instead.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx

from .common import make_finding

OSV_URL = "https://api.osv.dev/v1/query"


def parse_manifests(root: Path) -> list[tuple[str, str, str, str]]:
    """Return (ecosystem, package, version, manifest_rel_path)."""
    deps: list[tuple[str, str, str, str]] = []

    pkg_json = root / "package.json"
    if pkg_json.exists():
        try:
            data = json.loads(pkg_json.read_text(errors="ignore"))
            for section in ("dependencies", "devDependencies"):
                for name, ver in (data.get(section) or {}).items():
                    v = re.sub(r"^[\^~>=<\s]+", "", str(ver))
                    if v and v[0].isdigit():
                        deps.append(("npm", name, v, "package.json"))
        except (ValueError, OSError):
            pass
    lock = root / "package-lock.json"
    if lock.exists():
        try:
            data = json.loads(lock.read_text(errors="ignore"))
            for name, info in (data.get("packages") or {}).items():
                if name.startswith("node_modules/") and isinstance(info, dict) and info.get("version"):
                    deps.append(("npm", name.replace("node_modules/", ""), str(info["version"]), "package-lock.json"))
        except (ValueError, OSError):
            pass

    req = root / "requirements.txt"
    if req.exists():
        for line in req.read_text(errors="ignore").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)", line)
            if m:
                deps.append(("PyPI", m.group(1), m.group(2), "requirements.txt"))

    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        text = pyproject.read_text(errors="ignore")
        for m in re.finditer(r'"([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=)\s*([0-9][^"]*)"', text):
            deps.append(("PyPI", m.group(1), m.group(2).strip(), "pyproject.toml"))

    composer = root / "composer.json"
    if composer.exists():
        try:
            data = json.loads(composer.read_text(errors="ignore"))
            for name, ver in (data.get("require") or {}).items():
                v = re.sub(r"^[\^~>=<\s]+", "", str(ver))
                if "/" in name and v and v[0].isdigit():
                    deps.append(("Packagist", name, v, "composer.json"))
        except (ValueError, OSError):
            pass

    pom = root / "pom.xml"
    if pom.exists():
        try:
            tree = ET.parse(pom)
            ns = {"m": "http://maven.apache.org/POM/4.0.0"}
            for dep in tree.getroot().iter():
                if dep.tag.endswith("dependency"):
                    gid = aid = ver = None
                    for child in dep:
                        tag = child.tag.split("}")[-1]
                        if tag == "groupId":
                            gid = (child.text or "").strip()
                        elif tag == "artifactId":
                            aid = (child.text or "").strip()
                        elif tag == "version":
                            ver = (child.text or "").strip()
                    if gid and aid and ver and not ver.startswith("${"):
                        deps.append(("Maven", f"{gid}:{aid}", ver, "pom.xml"))
        except (ET.ParseError, OSError):
            pass

    # De-duplicate, cap the number of OSV queries per scan.
    seen: set[tuple[str, str, str]] = set()
    unique = []
    for eco, name, ver, src in deps:
        key = (eco, name.lower(), ver)
        if key not in seen:
            seen.add(key)
            unique.append((eco, name, ver, src))
    return unique[:200]


def _osv_severity(vuln: dict) -> str:
    sev = "medium"
    for s in vuln.get("severity", []) or []:
        score = s.get("score", "")
        try:
            base = float(str(score).split("/")[0].split(":")[-1]) if score else 0
        except ValueError:
            base = 0
        if base >= 9:
            return "critical"
        if base >= 7:
            sev = "high"
        elif base >= 4:
            sev = "medium"
        elif base > 0:
            sev = "low"
    summary = (vuln.get("summary") or "").lower()
    if "critical" in summary:
        return "critical"
    if "high" in summary and sev == "medium":
        return "high"
    return sev


async def scan_dependencies(root: Path) -> tuple[list[dict], list[str], list[tuple[str, str, str, str]]]:
    """Returns (findings, coverage_notes, parsed_deps)."""
    deps = parse_manifests(root)
    findings: list[dict] = []
    coverage: list[str] = []
    if not deps:
        coverage.append("Dependency check: no supported manifest with pinned versions found.")
        return findings, coverage, deps
    coverage.append(f"Dependency check: {len(deps)} pinned dependencies parsed from manifests.")
    online = True
    async with httpx.AsyncClient(timeout=15.0, trust_env=False) as client:
        for eco, name, version, src in deps:
            try:
                resp = await client.post(OSV_URL, json={
                    "package": {"name": name, "ecosystem": eco}, "version": version})
                resp.raise_for_status()
                data = resp.json()
            except Exception:  # noqa: BLE001 - offline must not fabricate results
                online = False
                break
            for vuln in data.get("vulns", []) or []:
                fixed = None
                for affected in vuln.get("affected", []) or []:
                    for rng in affected.get("ranges", []) or []:
                        for event in rng.get("events", []) or []:
                            if "fixed" in event:
                                fixed = event["fixed"]
                findings.append(make_finding(
                    title=f"Vulnerable dependency: {name} {version} — {vuln.get('summary') or vuln.get('id')}",
                    vuln_type="dependency_vulnerability", severity=_osv_severity(vuln),
                    confidence="high",
                    description=(vuln.get("details") or vuln.get("summary") or "")[:500],
                    affected_file=src,
                    evidence=f"{name}@{version} ({eco}) — {vuln.get('id')}",
                    remediation=(f"Upgrade {name} to version {fixed} or later." if fixed
                                 else f"Upgrade {name} to a version without {vuln.get('id')}; check the OSV advisory."),
                    scanner_name="osv", identifier=vuln.get("id")))
    if not online:
        coverage.append("Dependency check limitation: OSV API could not be reached (no network?) — "
                        "dependency vulnerabilities were NOT checked; no results were fabricated.")
    return findings, coverage, deps
