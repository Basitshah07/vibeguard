"""FR-02 dashboard aggregation — strictly scoped to the current user."""
from fastapi import APIRouter, Depends

from ..db.store import Store
from ..dependencies import get_current_user, get_db
from ..models.schemas import DashboardOut, ProjectScore
from .scans import _out as scan_out

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("", response_model=DashboardOut)
async def dashboard(user: dict = Depends(get_current_user), store: Store = Depends(get_db)):
    projects = await store.list_projects(user["id"])
    vulns = await store.list_vulnerabilities_for_user(user["id"])
    recent = await store.list_scans(user["id"], limit=10)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulns:
        sev = str(v.get("severity", "")).lower()
        if sev in counts:
            counts[sev] += 1

    scores = [
        ProjectScore(
            project_id=p["id"], project_name=p["project_name"],
            security_score=await store.latest_score_for_project(p["id"]),
        )
        for p in projects
    ]

    return DashboardOut(
        total_projects=len(projects),
        total_vulnerabilities=len(vulns),
        critical_vulnerabilities=counts["critical"],
        high_vulnerabilities=counts["high"],
        medium_vulnerabilities=counts["medium"],
        low_vulnerabilities=counts["low"],
        recent_scans=[scan_out(s) for s in recent],
        latest_project_scores=scores,
    )
