"""Scans (FR-04, FR-12, FR-13, FR-14): start async scans, poll status,
fetch findings, compare two scans, download the PDF report. Owner only.
"""
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Response, status
from pydantic import BaseModel

from ..db.store import Store
from ..dependencies import get_current_user, get_db
from ..models.schemas import (ScanCompareOut, ScanOut, ScanStatus, ScanType,
                              VulnerabilityOut)
from ..scanners.common import fingerprint
from ..scanners.orchestrator import run_scan
from ..services.reporting import build_pdf

router = APIRouter(prefix="/api/scans", tags=["scans"])


class ScanCreate(BaseModel):
    project_id: str
    scan_type: ScanType


def _out(s: dict) -> ScanOut:
    return ScanOut(
        id=s["id"], project_id=s["project_id"], user_id=s["user_id"],
        scan_type=s["scan_type"], scan_status=s["scan_status"],
        security_score=s.get("security_score"), total_findings=s.get("total_findings", 0),
        started_at=s.get("started_at"), completed_at=s.get("completed_at"),
        coverage_summary=s.get("coverage_summary"),
    )


def _finding_out(v: dict) -> VulnerabilityOut:
    return VulnerabilityOut(
        id=v["id"], scan_id=v["scan_id"], vulnerability_title=v["vulnerability_title"],
        vulnerability_type=v["vulnerability_type"], severity=v["severity"],
        confidence=v.get("confidence", "medium"), description=v.get("description", ""),
        affected_file=v.get("affected_file"), affected_line=v.get("affected_line"),
        evidence=v.get("evidence"), remediation=v.get("remediation"),
        scanner_name=v.get("scanner_name"), vulnerability_identifier=v.get("vulnerability_identifier"),
        simple_explanation=v.get("simple_explanation"),
        technical_explanation=v.get("technical_explanation"),
        potential_impact=v.get("potential_impact"),
        secure_example=v.get("secure_example"),
    )


async def _owned_scan(store: Store, user: dict, scan_id: str) -> dict:
    scan = await store.get_scan(scan_id)
    if scan is None or scan["user_id"] != user["id"]:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return scan


def _validate_scan_type(project: dict, scan_type: ScanType) -> None:
    """FR-04: combined needs both inputs; each type needs its own input."""
    has_source = bool(project.get("repository_url") or project.get("source_path"))
    has_site = bool(project.get("website_url"))
    if scan_type == ScanType.source_code and not has_source:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Source-code scan needs a repository or uploaded archive on the project")
    if scan_type == ScanType.website and not has_site:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Website scan needs a website URL on the project")
    if scan_type == ScanType.combined and not (has_source and has_site):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Combined scan needs both source code and a website URL on the project")


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(payload: ScanCreate, background: BackgroundTasks,
                      user: dict = Depends(get_current_user), store: Store = Depends(get_db)):
    project = await store.get_project(payload.project_id)
    if project is None or project["user_id"] != user["id"]:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    _validate_scan_type(project, payload.scan_type)
    scan = await store.create_scan({
        "project_id": payload.project_id,
        "user_id": user["id"],
        "scan_type": payload.scan_type.value,
        "scan_status": ScanStatus.pending.value,
        "security_score": None,
        "total_findings": 0,
        "started_at": datetime.now(timezone.utc),
        "completed_at": None,
        "coverage_summary": None,
    })
    background.add_task(run_scan, store, scan["id"])
    return _out(scan)


@router.get("", response_model=list[ScanOut])
async def list_scans(user: dict = Depends(get_current_user), store: Store = Depends(get_db)):
    return [_out(s) for s in await store.list_scans(user["id"])]


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str, user: dict = Depends(get_current_user),
                   store: Store = Depends(get_db)):
    return _out(await _owned_scan(store, user, scan_id))


@router.get("/{scan_id}/findings", response_model=list[VulnerabilityOut])
async def get_findings(scan_id: str, user: dict = Depends(get_current_user),
                       store: Store = Depends(get_db)):
    await _owned_scan(store, user, scan_id)
    findings = await store.list_vulnerabilities_for_scan(scan_id)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda v: order.get(str(v.get("severity", "info")).lower(), 5))
    return [_finding_out(v) for v in findings]


@router.get("/{scan_id}/compare/{other_scan_id}", response_model=ScanCompareOut)
async def compare_scans(scan_id: str, other_scan_id: str,
                        user: dict = Depends(get_current_user), store: Store = Depends(get_db)):
    """FR-13: findings in `scan_id` that are new vs other, resolved, persistent."""
    base = await _owned_scan(store, user, scan_id)
    other = await _owned_scan(store, user, other_scan_id)
    if base["project_id"] != other["project_id"]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Only scans of the same project can be compared")
    base_findings = await store.list_vulnerabilities_for_scan(scan_id)
    other_findings = await store.list_vulnerabilities_for_scan(other_scan_id)
    other_keys = {fingerprint(f) for f in other_findings}
    base_keys = {fingerprint(f) for f in base_findings}
    return ScanCompareOut(
        base_scan_id=scan_id, other_scan_id=other_scan_id,
        new_findings=[_finding_out(f) for f in base_findings if fingerprint(f) not in other_keys],
        resolved_findings=[_finding_out(f) for f in other_findings if fingerprint(f) not in base_keys],
        persistent_findings=[_finding_out(f) for f in base_findings if fingerprint(f) in other_keys],
    )


@router.get("/{scan_id}/report")
async def download_report(scan_id: str, user: dict = Depends(get_current_user),
                          store: Store = Depends(get_db)):
    """FR-12: PDF report, owner only. Generated on demand from stored findings."""
    scan = await _owned_scan(store, user, scan_id)
    if scan["scan_status"] != ScanStatus.completed.value:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Report is available once the scan has completed")
    project = await store.get_project(scan["project_id"])
    findings = await store.list_vulnerabilities_for_scan(scan_id)
    pdf = build_pdf(project or {}, scan, findings)
    if await store.get_report_for_scan(scan_id) is None:
        await store.create_report({
            "scan_id": scan_id, "user_id": user["id"], "report_format": "pdf",
            "report_location": f"generated-on-demand:/api/scans/{scan_id}/report",
        })
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="vibeguard-report-{scan_id}.pdf"'})


@router.post("/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(scan_id: str, user: dict = Depends(get_current_user),
                      store: Store = Depends(get_db)):
    scan = await _owned_scan(store, user, scan_id)
    if scan["scan_status"] in (ScanStatus.completed.value, ScanStatus.cancelled.value):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Scan cannot be cancelled")
    await store.update_scan_status(scan_id, ScanStatus.cancelled.value)
    scan["scan_status"] = ScanStatus.cancelled.value
    return _out(scan)
