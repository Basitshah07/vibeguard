"""Data-store abstraction.

Production uses Motor + MongoDB (`MongoStore`). Tests / local dev without a
Mongo server use `InMemoryStore` — selected *explicitly* via TESTING=1 or
USE_IN_MEMORY_DB=1 (see app/config.py and README). The production path is
never silently swapped.

Both stores expose the same async repository-style methods and return plain
dicts with an ``id`` string field, so routers/services don't care which
backend is active.
"""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Protocol


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id() -> str:
    return uuid.uuid4().hex


class Store(Protocol):
    async def create_user(self, doc: dict) -> dict: ...
    async def get_user_by_email(self, email: str) -> dict | None: ...
    async def get_user_by_id(self, user_id: str) -> dict | None: ...
    async def update_user_password(self, user_id: str, password_hash: str) -> None: ...
    async def set_reset_token(self, user_id: str, token: str) -> None: ...
    async def get_user_by_reset_token(self, token: str) -> dict | None: ...
    async def create_project(self, doc: dict) -> dict: ...
    async def list_projects(self, user_id: str) -> list[dict]: ...
    async def get_project(self, project_id: str) -> dict | None: ...
    async def create_scan(self, doc: dict) -> dict: ...
    async def list_scans(self, user_id: str, limit: int = 50) -> list[dict]: ...
    async def get_scan(self, scan_id: str) -> dict | None: ...
    async def update_scan_status(self, scan_id: str, status: str) -> None: ...
    async def update_scan(self, scan_id: str, fields: dict) -> None: ...
    async def update_project(self, project_id: str, fields: dict) -> None: ...
    async def add_vulnerabilities(self, docs: list[dict]) -> list[dict]: ...
    async def list_vulnerabilities_for_scan(self, scan_id: str) -> list[dict]: ...
    async def list_scans_for_project(self, project_id: str) -> list[dict]: ...
    async def create_report(self, doc: dict) -> dict: ...
    async def get_report_for_scan(self, scan_id: str) -> dict | None: ...
    async def list_vulnerabilities_for_user(self, user_id: str) -> list[dict]: ...
    async def latest_score_for_project(self, project_id: str) -> int | None: ...


# --- In-memory implementation (tests / dev only) -----------------------------
class InMemoryStore:
    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.projects: dict[str, dict] = {}
        self.scans: dict[str, dict] = {}
        self.vulnerabilities: dict[str, dict] = {}
        self.reports: dict[str, dict] = {}

    async def create_user(self, doc: dict) -> dict:
        doc = {**doc, "id": _new_id(), "created_at": _now(), "updated_at": _now()}
        self.users[doc["id"]] = doc
        return doc

    async def get_user_by_email(self, email: str) -> dict | None:
        return next((u for u in self.users.values() if u["email"] == email.lower()), None)

    async def get_user_by_id(self, user_id: str) -> dict | None:
        return self.users.get(user_id)

    async def update_user_password(self, user_id: str, password_hash: str) -> None:
        if user_id in self.users:
            self.users[user_id]["password_hash"] = password_hash
            self.users[user_id]["reset_token"] = None

    async def set_reset_token(self, user_id: str, token: str) -> None:
        if user_id in self.users:
            self.users[user_id]["reset_token"] = token

    async def get_user_by_reset_token(self, token: str) -> dict | None:
        if not token:
            return None
        return next((u for u in self.users.values() if u.get("reset_token") == token), None)

    async def create_project(self, doc: dict) -> dict:
        doc = {**doc, "id": _new_id(), "created_at": _now()}
        self.projects[doc["id"]] = doc
        return doc

    async def list_projects(self, user_id: str) -> list[dict]:
        return [p for p in self.projects.values() if p["user_id"] == user_id]

    async def get_project(self, project_id: str) -> dict | None:
        return self.projects.get(project_id)

    async def create_scan(self, doc: dict) -> dict:
        doc = {**doc, "id": _new_id()}
        self.scans[doc["id"]] = doc
        return doc

    async def list_scans(self, user_id: str, limit: int = 50) -> list[dict]:
        rows = [s for s in self.scans.values() if s["user_id"] == user_id]
        rows.sort(key=lambda s: s.get("started_at") or _now(), reverse=True)
        return rows[:limit]

    async def get_scan(self, scan_id: str) -> dict | None:
        return self.scans.get(scan_id)

    async def update_scan_status(self, scan_id: str, status: str) -> None:
        if scan_id in self.scans:
            self.scans[scan_id]["scan_status"] = status

    async def update_scan(self, scan_id: str, fields: dict) -> None:
        if scan_id in self.scans:
            self.scans[scan_id].update(fields)

    async def update_project(self, project_id: str, fields: dict) -> None:
        if project_id in self.projects:
            self.projects[project_id].update(fields)

    async def add_vulnerabilities(self, docs: list[dict]) -> list[dict]:
        out = []
        for doc in docs:
            doc = {**doc, "id": _new_id()}
            self.vulnerabilities[doc["id"]] = doc
            out.append(doc)
        return out

    async def list_vulnerabilities_for_scan(self, scan_id: str) -> list[dict]:
        return [v for v in self.vulnerabilities.values() if v["scan_id"] == scan_id]

    async def list_scans_for_project(self, project_id: str) -> list[dict]:
        rows = [s for s in self.scans.values() if s["project_id"] == project_id]
        rows.sort(key=lambda s: s.get("started_at") or _now(), reverse=True)
        return rows

    async def create_report(self, doc: dict) -> dict:
        doc = {**doc, "id": _new_id(), "generated_at": _now()}
        self.reports[doc["id"]] = doc
        return doc

    async def get_report_for_scan(self, scan_id: str) -> dict | None:
        return next((r for r in self.reports.values() if r["scan_id"] == scan_id), None)

    async def list_vulnerabilities_for_user(self, user_id: str) -> list[dict]:
        scan_ids = {s["id"] for s in self.scans.values() if s["user_id"] == user_id}
        return [v for v in self.vulnerabilities.values() if v["scan_id"] in scan_ids]

    async def latest_score_for_project(self, project_id: str) -> int | None:
        rows = [s for s in self.scans.values()
                if s["project_id"] == project_id and s.get("security_score") is not None]
        if not rows:
            return None
        rows.sort(key=lambda s: s.get("completed_at") or s.get("started_at") or _now(), reverse=True)
        return rows[0]["security_score"]

    # Test/dev seeding helper (not used by routers in Phase 1)
    async def add_vulnerability(self, doc: dict) -> dict:
        doc = {**doc, "id": _new_id()}
        self.vulnerabilities[doc["id"]] = doc
        return doc


# --- MongoDB implementation (production) --------------------------------------
class MongoStore:
    """Motor-backed store. Collections match SRS Section 7."""

    def __init__(self, mongodb_url: str, database_name: str) -> None:
        from motor.motor_asyncio import AsyncIOMotorClient  # imported lazily

        self._client = AsyncIOMotorClient(mongodb_url)
        db = self._client[database_name]
        self.users = db["users"]
        self.projects = db["projects"]
        self.scans = db["scans"]
        self.vulnerabilities = db["vulnerabilities"]
        self.reports = db["reports"]

    @staticmethod
    def _out(doc: dict | None) -> dict | None:
        if doc is None:
            return None
        doc = dict(doc)
        doc["id"] = str(doc.pop("_id"))
        return doc

    async def create_user(self, doc: dict) -> dict:
        doc = {**doc, "created_at": _now(), "updated_at": _now()}
        res = await self.users.insert_one(doc)
        doc["_id"] = res.inserted_id
        return self._out(doc)

    async def get_user_by_email(self, email: str) -> dict | None:
        return self._out(await self.users.find_one({"email": email.lower()}))

    async def get_user_by_id(self, user_id: str) -> dict | None:
        from bson import ObjectId
        try:
            return self._out(await self.users.find_one({"_id": ObjectId(user_id)}))
        except Exception:
            return self._out(await self.users.find_one({"_id": user_id}))

    async def update_user_password(self, user_id: str, password_hash: str) -> None:
        from bson import ObjectId
        try:
            oid: Any = ObjectId(user_id)
        except Exception:
            oid = user_id
        await self.users.update_one(
            {"_id": oid}, {"$set": {"password_hash": password_hash, "reset_token": None}})

    async def set_reset_token(self, user_id: str, token: str) -> None:
        from bson import ObjectId
        try:
            oid: Any = ObjectId(user_id)
        except Exception:
            oid = user_id
        await self.users.update_one({"_id": oid}, {"$set": {"reset_token": token}})

    async def get_user_by_reset_token(self, token: str) -> dict | None:
        if not token:
            return None
        return self._out(await self.users.find_one({"reset_token": token}))

    async def create_project(self, doc: dict) -> dict:
        doc = {**doc, "created_at": _now()}
        res = await self.projects.insert_one(doc)
        doc["_id"] = res.inserted_id
        return self._out(doc)

    async def list_projects(self, user_id: str) -> list[dict]:
        cur = self.projects.find({"user_id": user_id})
        return [self._out(d) async for d in cur]

    async def get_project(self, project_id: str) -> dict | None:
        from bson import ObjectId
        try:
            return self._out(await self.projects.find_one({"_id": ObjectId(project_id)}))
        except Exception:
            return self._out(await self.projects.find_one({"_id": project_id}))

    async def create_scan(self, doc: dict) -> dict:
        res = await self.scans.insert_one(doc)
        doc["_id"] = res.inserted_id
        return self._out(doc)

    async def list_scans(self, user_id: str, limit: int = 50) -> list[dict]:
        cur = self.scans.find({"user_id": user_id}).sort("started_at", -1).limit(limit)
        return [self._out(d) async for d in cur]

    async def get_scan(self, scan_id: str) -> dict | None:
        from bson import ObjectId
        try:
            return self._out(await self.scans.find_one({"_id": ObjectId(scan_id)}))
        except Exception:
            return self._out(await self.scans.find_one({"_id": scan_id}))

    async def update_scan_status(self, scan_id: str, status: str) -> None:
        await self.update_scan(scan_id, {"scan_status": status})

    @staticmethod
    def _oid(value: str) -> Any:
        from bson import ObjectId
        try:
            return ObjectId(value)
        except Exception:
            return value

    async def update_scan(self, scan_id: str, fields: dict) -> None:
        await self.scans.update_one({"_id": self._oid(scan_id)}, {"$set": fields})

    async def update_project(self, project_id: str, fields: dict) -> None:
        await self.projects.update_one({"_id": self._oid(project_id)}, {"$set": fields})

    async def add_vulnerabilities(self, docs: list[dict]) -> list[dict]:
        out = []
        for doc in docs:
            doc = dict(doc)
            res = await self.vulnerabilities.insert_one(doc)
            doc["_id"] = res.inserted_id
            out.append(self._out(doc))
        return out

    async def list_vulnerabilities_for_scan(self, scan_id: str) -> list[dict]:
        cur = self.vulnerabilities.find({"scan_id": scan_id})
        return [self._out(d) async for d in cur]

    async def list_scans_for_project(self, project_id: str) -> list[dict]:
        cur = self.scans.find({"project_id": project_id}).sort("started_at", -1)
        return [self._out(d) async for d in cur]

    async def create_report(self, doc: dict) -> dict:
        doc = {**doc, "generated_at": _now()}
        res = await self.reports.insert_one(doc)
        doc["_id"] = res.inserted_id
        return self._out(doc)

    async def get_report_for_scan(self, scan_id: str) -> dict | None:
        return self._out(await self.reports.find_one({"scan_id": scan_id}))

    async def list_vulnerabilities_for_user(self, user_id: str) -> list[dict]:
        scans = await self.list_scans(user_id, limit=10000)
        scan_ids = [s["id"] for s in scans]
        cur = self.vulnerabilities.find({"scan_id": {"$in": scan_ids}})
        return [self._out(d) async for d in cur]

    async def latest_score_for_project(self, project_id: str) -> int | None:
        cur = (self.scans.find({"project_id": project_id, "security_score": {"$ne": None}})
               .sort("completed_at", -1).limit(1))
        rows = [self._out(d) async for d in cur]
        return rows[0]["security_score"] if rows else None


def new_reset_token() -> str:
    return secrets.token_urlsafe(32)


_store: Store | None = None


def get_store() -> Store:
    """Singleton store, chosen once from settings."""
    global _store
    if _store is None:
        from ..config import get_settings

        settings = get_settings()
        if settings.in_memory:
            _store = InMemoryStore()
        else:
            _store = MongoStore(settings.mongodb_url, settings.database_name)
    return _store


def reset_store_for_tests() -> None:
    global _store
    _store = None
