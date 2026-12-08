"""Scan orchestrator (FR-04/FR-14): runs the engines, normalizes findings,
classifies severity, computes the FR-10 score, stores everything.

Status flow: pending -> running -> completed | failed.
Source for a scan comes from, in order: the project's stored source_path
(ZIP uploads), a fresh shallow clone (repository projects), or nothing
(website-only scans).
"""
from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

from ..db.store import Store
from ..services.source import clone_repo, data_root, iter_source_files, read_text
from . import code_scan, deps, secrets, website
from .common import calculate_score
from .explanations import explain, maybe_llm_enrich

SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php", ".html", ".css",
                     ".txt", ".env", ".json", ".toml", ".xml", ".yml", ".yaml", ".ini", ".cfg"}
MANIFEST_NAMES = {"package.json", "package-lock.json", "requirements.txt", "pyproject.toml",
                  "pom.xml", "composer.json"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _prepare_source(project: dict, scan_id: str) -> Path | None:
    """Return a directory with the project's source, or None."""
    stored = project.get("source_path")
    if stored and Path(stored).exists():
        return Path(stored)
    repo_url = project.get("repository_url")
    if repo_url:
        dest = data_root() / "clones" / scan_id
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        dest.parent.mkdir(parents=True, exist_ok=True)
        clone_repo(repo_url, dest)  # raises HTTPException on failure
        return dest
    return None


async def run_scan(store: Store, scan_id: str) -> None:
    """Execute a scan end-to-end. Never raises — failures mark the scan failed."""
    scan = await store.get_scan(scan_id)
    if scan is None or scan.get("scan_status") == "cancelled":
        return
    await store.update_scan(scan_id, {"scan_status": "running", "started_at": _now()})
    coverage: list[str] = []
    try:
        project = await store.get_project(scan["project_id"])
        if project is None:
            raise RuntimeError("Project not found")
        scan_type = scan["scan_type"]
        findings: list[dict] = []

        if scan_type in ("source_code", "combined"):
            source_dir = await _prepare_source(project, scan_id)
            if source_dir is None:
                coverage.append("Source scan skipped: project has no uploaded archive or repository URL.")
            else:
                files = list(iter_source_files(source_dir))
                scanned = 0
                for rel, path in files:
                    ext = path.suffix.lower()
                    if ext not in SOURCE_EXTENSIONS and path.name not in MANIFEST_NAMES and not path.name.startswith(".env"):
                        continue
                    text = read_text(path)
                    if text is None:
                        continue
                    scanned += 1
                    findings.extend(secrets.scan_text(rel, text))
                    if ext in code_scan.TEXT_EXTENSIONS:
                        findings.extend(code_scan.scan_text(rel, text, ext))
                coverage.append(f"Source scan: {scanned} text files checked for secrets and insecure code patterns "
                                f"(Python/JS/TS/Java/PHP/HTML/CSS).")
                dep_findings, dep_coverage, _ = await deps.scan_dependencies(source_dir)
                findings.extend(dep_findings)
                coverage.extend(dep_coverage)

        if scan_type in ("website", "combined"):
            url = project.get("website_url")
            if not url:
                coverage.append("Website scan skipped: project has no website URL.")
            else:
                web_findings, web_coverage = website.scan_website(url)
                findings.extend(web_findings)
                coverage.extend(web_coverage)

        # De-duplicate identical findings (same file/line/title).
        seen: set[tuple] = set()
        unique: list[dict] = []
        for f in findings:
            key = (f["vulnerability_title"], f.get("affected_file"), f.get("affected_line"),
                   f.get("vulnerability_identifier"))
            if key not in seen:
                seen.add(key)
                unique.append(f)

        enriched = []
        for f in unique:
            e = explain(f)
            e = await maybe_llm_enrich(e)
            e["scan_id"] = scan_id
            enriched.append(e)
        if enriched:
            await store.add_vulnerabilities(enriched)

        score = calculate_score(enriched)
        await store.update_scan(scan_id, {
            "scan_status": "completed",
            "security_score": score,
            "total_findings": len(enriched),
            "completed_at": _now(),
            "coverage_summary": " ".join(coverage) if coverage else "Scan completed.",
        })
    except Exception as exc:  # noqa: BLE001 - a failed scan must be recorded, not crash the API
        await store.update_scan(scan_id, {
            "scan_status": "failed",
            "completed_at": _now(),
            "coverage_summary": f"Scan failed: {str(exc)[:300]}",
        })
