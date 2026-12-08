"""Pydantic schemas + domain enums (SRS Sections 7, 8, FR-09, FR-14)."""
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, EmailStr, Field


# --- Enums -----------------------------------------------------------------
class UserRole(str, Enum):
    user = "user"
    admin = "admin"


class ProjectType(str, Enum):
    website = "website"
    repository = "repository"
    archive = "archive"
    combined = "combined"


class ScanType(str, Enum):
    source_code = "source_code"
    website = "website"
    combined = "combined"


class ScanStatus(str, Enum):  # FR-14
    pending = "pending"
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class Severity(str, Enum):  # FR-09
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


# --- Auth (FR-01) -----------------------------------------------------------
class UserRegister(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    """Never includes password_hash (SRS 4.2)."""
    id: str
    name: str
    email: EmailStr
    role: UserRole = UserRole.user
    created_at: datetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str = Field(min_length=8, max_length=128)


class MessageOut(BaseModel):
    message: str


# --- Projects (Section 7.2) --------------------------------------------------
class ProjectCreate(BaseModel):
    project_name: str = Field(min_length=1, max_length=200)
    project_type: ProjectType
    repository_url: str | None = None
    website_url: str | None = None
    # SRS Section 9: the user must confirm they own / may scan the target.
    authorization_confirmed: bool = False


class ProjectOut(BaseModel):
    id: str
    user_id: str
    project_name: str
    project_type: ProjectType
    repository_url: str | None = None
    website_url: str | None = None
    created_at: datetime
    latest_security_score: int | None = None


# --- Scans / Vulnerabilities / Reports (Sections 7.3-7.5) --------------------
class ScanOut(BaseModel):
    id: str
    project_id: str
    user_id: str
    scan_type: ScanType
    scan_status: ScanStatus
    security_score: int | None = None
    total_findings: int = 0
    started_at: datetime | None = None
    completed_at: datetime | None = None
    coverage_summary: str | None = None


class VulnerabilityOut(BaseModel):
    id: str
    scan_id: str
    vulnerability_title: str
    vulnerability_type: str
    severity: Severity
    confidence: str = "medium"
    description: str = ""
    affected_file: str | None = None
    affected_line: int | None = None
    evidence: str | None = None  # secrets must be masked before storage (FR-06)
    remediation: str | None = None
    scanner_name: str | None = None
    vulnerability_identifier: str | None = None
    # FR-11 explanation fields (knowledge-base generated, grounded in finding)
    simple_explanation: str | None = None
    technical_explanation: str | None = None
    potential_impact: str | None = None
    secure_example: str | None = None


class ScanCompareOut(BaseModel):
    base_scan_id: str
    other_scan_id: str
    new_findings: list[VulnerabilityOut] = []
    resolved_findings: list[VulnerabilityOut] = []
    persistent_findings: list[VulnerabilityOut] = []


class ReportOut(BaseModel):
    id: str
    scan_id: str
    user_id: str
    report_format: str = "pdf"
    report_location: str | None = None
    generated_at: datetime


# --- Dashboard (FR-02) --------------------------------------------------------
class ProjectScore(BaseModel):
    project_id: str
    project_name: str
    security_score: int | None = None


class DashboardOut(BaseModel):
    total_projects: int = 0
    total_vulnerabilities: int = 0
    critical_vulnerabilities: int = 0
    high_vulnerabilities: int = 0
    medium_vulnerabilities: int = 0
    low_vulnerabilities: int = 0
    recent_scans: list[ScanOut] = []
    latest_project_scores: list[ProjectScore] = []
