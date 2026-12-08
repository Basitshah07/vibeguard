"""Source acquisition (Phase 2, FR-03): ZIP extraction + Git clone, safely.

ZIP safety (SRS 9.10): .zip only, upload size cap, uncompressed size cap,
file-count cap, absolute paths and `..` traversal (zip-slip) rejected.
Git safety (SRS 9.3/9.4): only http(s) URLs, private/local hosts rejected,
shallow clone with timeout in a dedicated directory.
"""
from __future__ import annotations

import io
import os
import re
import subprocess
import zipfile
from pathlib import Path

from fastapi import HTTPException, status

from ..config import get_settings

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
MAX_FILE_BYTES = 2_000_000  # per-file cap for text scanning


def data_root() -> Path:
    root = Path(get_settings().data_dir)
    if not root.is_absolute():
        root = Path.cwd() / root
    root.mkdir(parents=True, exist_ok=True)
    return root


def validate_repo_url(url: str) -> str:
    """Return cleaned repo URL or raise 400. Blocks SSRF-ish targets."""
    from ..scanners.website import validate_scan_url

    url = (url or "").strip()
    if not re.match(r"^https?://", url):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Repository URL must start with http:// or https://")
    # Reuse the SSRF guard: host must not resolve to private/local addresses.
    validate_scan_url(url, allow_private=False)
    return url


def extract_zip_safely(content: bytes, dest: Path) -> int:
    """Extract `content` into dest with all SRS 9.10 checks. Returns file count."""
    settings = get_settings()
    max_upload = settings.max_upload_mb * 1024 * 1024
    max_uncompressed = settings.max_uncompressed_mb * 1024 * 1024
    if len(content) > max_upload:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            f"ZIP exceeds the {settings.max_upload_mb} MB upload limit")
    try:
        zf = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Uploaded file is not a valid ZIP archive")
    infos = zf.infolist()
    if len(infos) > settings.max_archive_files:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"ZIP contains too many files (limit {settings.max_archive_files})")
    total_uncompressed = sum(i.file_size for i in infos)
    if total_uncompressed > max_uncompressed:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            f"ZIP expands beyond the {settings.max_uncompressed_mb} MB limit")
    dest_resolved = dest.resolve()
    count = 0
    for info in infos:
        name = info.filename
        if not name or name.endswith("/"):
            continue
        if os.path.isabs(name) or re.match(r"^[A-Za-z]:", name):
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                f"Unsafe absolute path in ZIP: {name}")
        target = (dest / name).resolve()
        if dest_resolved not in target.parents and target != dest_resolved:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                f"Unsafe path traversal in ZIP: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as out:
            while chunk := src.read(1024 * 256):
                out.write(chunk)
        count += 1
    return count


def clone_repo(url: str, dest: Path) -> None:
    """Shallow-clone a public repo into dest (isolated dir, timeout, no prompts)."""
    settings = get_settings()
    validate_repo_url(url)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--no-tags", url, str(dest)],
            capture_output=True, text=True, timeout=settings.git_clone_timeout_seconds, env=env,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Git clone timed out")
    if result.returncode != 0:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Could not clone repository (only public http(s) repos are supported)")
    # Rough size cap: refuse absurdly large clones.
    total = sum(p.stat().st_size for p in dest.rglob("*") if p.is_file())
    if total > get_settings().max_uncompressed_mb * 1024 * 1024:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Repository is too large to scan")


def iter_source_files(root: Path, limit: int = 5000):
    """Yield (relative_path, absolute_path) for files worth scanning."""
    count = 0
    for path in sorted(root.rglob("*")):
        if count >= limit:
            break
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.stat().st_size > MAX_FILE_BYTES and path.suffix.lower() not in {".json", ".xml", ".txt", ".toml"}:
            continue
        count += 1
        yield str(path.relative_to(root)), path


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
