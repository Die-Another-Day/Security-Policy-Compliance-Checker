import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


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

    class Config:
        from_attributes = True


class DeviceCreateResponse(BaseModel):
    device: DeviceOut
    token: str  # plaintext token, shown ONCE at creation time


# ---------- Agent <-> Backend ----------

class AgentHeartbeat(BaseModel):
    hostname: Optional[str] = None
    os_details: Optional[str] = None
    agent_version: Optional[str] = None


class AgentHeartbeatResponse(BaseModel):
    status: str
    scan_requested: bool


class CheckResultIn(BaseModel):
    category: str
    check_id: str
    title: str
    severity: str
    status: str
    expected: Optional[str] = None
    actual: Optional[str] = None
    remediation: Optional[str] = None
    reference: Optional[str] = None


class ScanSubmit(BaseModel):
    hostname: Optional[str] = None
    os_details: Optional[str] = None
    agent_version: Optional[str] = None
    results: List[CheckResultIn]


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
    total_checks: int
    passed_checks: int
    failed_checks: int
    warning_checks: int
    error_checks: int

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
