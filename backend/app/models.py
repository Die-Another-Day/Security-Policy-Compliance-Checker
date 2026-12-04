import datetime
import uuid

from sqlalchemy import (
    Column, String, Integer, Float, DateTime, ForeignKey, Text, Boolean
)
from sqlalchemy.orm import relationship

from .database import Base


def now():
    return datetime.datetime.utcnow()


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    email = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    password_salt = Column(String, nullable=False)
    created_at = Column(DateTime, default=now)

    devices = relationship("Device", back_populates="owner")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=True)
    action = Column(String, nullable=False)  # e.g. "register", "login", "device.create"
    resource_type = Column(String, nullable=True)  # e.g. "device", "scan"
    resource_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=now)


def log_audit(db, action, resource_type=None, resource_id=None, user_id=None):
    """Append one audit-log row. Never logs tokens or passwords."""
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
    )
    db.add(entry)
    return entry


class Device(Base):
    __tablename__ = "devices"

    id = Column(String, primary_key=True)  # e.g. DEV-001
    name = Column(String, nullable=False)
    os_type = Column(String, nullable=False)  # "linux" | "windows"
    token_hash = Column(String, nullable=False)
    token_salt = Column(String, nullable=False)
    token_expires_at = Column(DateTime, nullable=True)  # 90 days from creation/rotation
    owner_id = Column(String, ForeignKey("users.id"), nullable=True)
    # owner_id NULL = legacy ownerless device. Such devices are
    # QUARANTINED: no user can list, view, scan or delete them; they
    # must be re-registered under an account.
    status = Column(String, default="pending")  # pending | connected | disconnected
    hostname = Column(String, nullable=True)
    os_details = Column(String, nullable=True)
    agent_version = Column(String, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=now)
    pending_scan = Column(Boolean, default=False)  # set True when user clicks "Start Scan"

    owner = relationship("User", back_populates="devices")
    scans = relationship("Scan", back_populates="device", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    device_id = Column(String, ForeignKey("devices.id"), nullable=False)
    status = Column(String, default="running")  # running | completed | failed
    started_at = Column(DateTime, default=now)
    completed_at = Column(DateTime, nullable=True)

    overall_score = Column(Float, nullable=True)      # 0-100 weighted compliance score
    risk_level = Column(String, nullable=True)         # Low | Medium | High | Critical
    control_set_version = Column(String, nullable=True)  # e.g. "2.0.0"
    total_checks = Column(Integer, default=0)
    passed_checks = Column(Integer, default=0)
    failed_checks = Column(Integer, default=0)
    warning_checks = Column(Integer, default=0)
    error_checks = Column(Integer, default=0)
    unevaluated_checks = Column(Integer, default=0)

    device = relationship("Device", back_populates="scans")
    results = relationship("CheckResult", back_populates="scan", cascade="all, delete-orphan")


class CheckResult(Base):
    __tablename__ = "check_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)

    category = Column(String, nullable=False)      # Authentication | Network | Logging | System
    check_id = Column(String, nullable=False)       # e.g. AUTH-01
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)        # critical | high | medium | low
    status = Column(String, nullable=False)          # pass | fail | warn | error
    expected = Column(Text, nullable=True)
    actual = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    reference = Column(String, nullable=True)        # CIS / NIST control mapping

    scan = relationship("Scan", back_populates="results")
