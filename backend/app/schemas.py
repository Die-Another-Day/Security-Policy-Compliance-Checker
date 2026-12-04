import datetime
import re
from typing import List, Optional
from pydantic import BaseModel, Field, field_validator

from .scoring import VALID_STATUSES


# ---------- Auth ----------

class UserRegister(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def _valid_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v):
            raise ValueError("invalid email address")
        return v


class UserLogin(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _valid_email(cls, v: str) -> str:
        return v.strip().lower()


class UserOut(BaseModel):
    id: str
    email: str
    created_at: datetime.datetime

    class Config:
        from_attributes = True


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# ---------- Device ----------

class DeviceCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    os_type: str = Field(..., pattern="^(linux|windows)$")


class DeviceOut(BaseModel):
    id: str
    name: str
    os_type: str
    status: str
    hostname: Optional[str] = None
    os_details: Optional[str] = None
    agent_version: Optional[str] = None
    last_seen: Optional[datetime.datetime] = None
    created_at: datetime.datetime
    pending_scan: bool
    token_expires_at: Optional[datetime.datetime] = None

    class Config:
        from_attributes = True


class DeviceCreateResponse(BaseModel):
    device: DeviceOut
    token: str  # plaintext token, shown ONCE at creation time


class DeviceRotateResponse(BaseModel):
    device: DeviceOut
    token: str  # plaintext token, shown ONCE at rotation time
    token_expires_at: datetime.datetime


# ---------- Agent <-> Backend ----------

class AgentHeartbeat(BaseModel):
    hostname: Optional[str] = None
    os_details: Optional[str] = None
    agent_version: Optional[str] = None


class AgentHeartbeatResponse(BaseModel):
    status: str
    scan_requested: bool


class CheckResultIn(BaseModel):
    # category/title/severity/remediation/reference are accepted for
    # backwards compatibility but are IGNORED on submit: the server
    # overwrites them from the canonical registry (see routers/agent.py).
    category: str
    check_id: str
    title: str
    severity: str
    status: str
    expected: Optional[str] = None
    actual: Optional[str] = None
    remediation: Optional[str] = None
    reference: Optional[str] = None

    @field_validator("status")
    @classmethod
    def _valid_status(cls, v: str) -> str:
        if v not in VALID_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(VALID_STATUSES)}")
        return v


class ScanSubmit(BaseModel):
    hostname: Optional[str] = None
    os_details: Optional[str] = None
    agent_version: Optional[str] = None
    results: List[CheckResultIn]

    @field_validator("results")
    @classmethod
    def _results_is_list(cls, v):
        if not isinstance(v, list):
            raise ValueError("results must be a list")
        return v


# ---------- Scan / Results ----------

class CheckResultOut(BaseModel):
    category: str
    check_id: str
    title: str
    severity: str
    status: str
    expected: Optional[str] = None
    actual: Optional[str] = None
    remediation: Optional[str] = None
    reference: Optional[str] = None

    class Config:
        from_attributes = True


class ScanOut(BaseModel):
    id: str
    device_id: str
    status: str
    started_at: datetime.datetime
    completed_at: Optional[datetime.datetime] = None
    overall_score: Optional[float] = None
    risk_level: Optional[str] = None
    control_set_version: Optional[str] = None
    total_checks: int
    passed_checks: int
    failed_checks: int
    warning_checks: int
    error_checks: int
    unevaluated_checks: int = 0

    class Config:
        from_attributes = True


class ScanDetailOut(ScanOut):
    results: List[CheckResultOut] = []


class DriftItem(BaseModel):
    check_id: str
    title: str
    category: str
    severity: str
    previous_status: str
    current_status: str
    change: str  # "improved" | "regressed"


class DriftOut(BaseModel):
    previous_scan_id: Optional[str]
    current_scan_id: str
    score_delta: Optional[float] = None
    changes: List[DriftItem] = []
