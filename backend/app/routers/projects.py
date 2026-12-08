"""Projects (FR-03): website URL / Git repository / ZIP archive submission.

Validation + safety: authorization confirmation is required (SRS 9.1),
website and repository URLs pass the SSRF guard, ZIP uploads go through the
safe extractor (zip-slip, size and count limits — SRS 9.10).
"""
import shutil
from pathlib import Path

from fastapi import (APIRouter, Depends, File, Form, HTTPException, UploadFile,
                     status)

from ..db.store import Store
from ..dependencies import get_current_user, get_db
from ..models.schemas import ProjectCreate, ProjectOut, ProjectType
from ..scanners.website import validate_scan_url
from ..services.source import data_root, extract_zip_safely, validate_repo_url

router = APIRouter(prefix="/api/projects", tags=["projects"])


async def _to_out(store: Store, p: dict) -> ProjectOut:
    return ProjectOut(
        id=p["id"], user_id=p["user_id"], project_name=p["project_name"],
        project_type=p["project_type"], repository_url=p.get("repository_url"),
        website_url=p.get("website_url"), created_at=p["created_at"],
        latest_security_score=await store.latest_score_for_project(p["id"]),
    )


def _require_authorization(confirmed: bool) -> None:
    if not confirmed:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "You must confirm you own this target or have permission to scan it")


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
async def create_project(payload: ProjectCreate, user: dict = Depends(get_current_user),
                         store: Store = Depends(get_db)):
    _require_authorization(payload.authorization_confirmed)
    repo = website = None
    if payload.repository_url:
        repo = validate_repo_url(payload.repository_url)
    if payload.website_url:
        website = validate_scan_url(payload.website_url.strip())
    if payload.project_type == ProjectType.website and not website:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "A website project needs a website_url")
    if payload.project_type == ProjectType.repository and not repo:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "A repository project needs a repository_url")
    if payload.project_type == ProjectType.combined and not (repo and website):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "A combined project needs both a repository_url and a website_url")
    if payload.project_type == ProjectType.archive:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Archive projects are created via POST /api/projects/upload (ZIP file)")
    project = await store.create_project({
        "user_id": user["id"],
        "project_name": payload.project_name.strip(),
        "project_type": payload.project_type.value,
        "repository_url": repo,
        "website_url": website,
        "source_path": None,
    })
    return await _to_out(store, project)


@router.post("/upload", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
async def upload_project(project_name: str = Form(...),
                         authorization_confirmed: bool = Form(False),
                         website_url: str | None = Form(None),
                         file: UploadFile = File(...),
                         user: dict = Depends(get_current_user),
                         store: Store = Depends(get_db)):
    """FR-03 Method C: ZIP archive upload with full safety validation."""
    _require_authorization(authorization_confirmed)
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Only .zip archives are accepted")
    content = await file.read()
    website = validate_scan_url(website_url.strip()) if website_url else None

    import uuid

    dest = data_root() / "uploads" / uuid.uuid4().hex
    try:
        extract_zip_safely(content, dest)
    except HTTPException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    project = await store.create_project({
        "user_id": user["id"],
        "project_name": project_name.strip(),
        "project_type": ProjectType.combined.value if website else ProjectType.archive.value,
        "repository_url": None,
        "website_url": website,
        "source_path": str(dest),
    })
    return await _to_out(store, project)


@router.get("", response_model=list[ProjectOut])
async def list_projects(user: dict = Depends(get_current_user), store: Store = Depends(get_db)):
    projects = await store.list_projects(user["id"])
    return [await _to_out(store, p) for p in projects]


@router.get("/{project_id}", response_model=ProjectOut)
async def get_project(project_id: str, user: dict = Depends(get_current_user),
                      store: Store = Depends(get_db)):
    project = await store.get_project(project_id)
    if project is None or project["user_id"] != user["id"]:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return await _to_out(store, project)


@router.get("/{project_id}/scans")
async def list_project_scans(project_id: str, user: dict = Depends(get_current_user),
                             store: Store = Depends(get_db)):
    from .scans import _out as scan_out

    project = await store.get_project(project_id)
    if project is None or project["user_id"] != user["id"]:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return [scan_out(s) for s in await store.list_scans_for_project(project_id)]
