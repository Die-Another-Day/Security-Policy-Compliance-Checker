import datetime
import uuid

from sqlalchemy import (
    Column, String, Integer, Float, DateTime, ForeignKey, Text, Boolean
)
from sqlalchemy.orm import relationship

from .database import Base


def now():
    return datetime.datetime.utcnow()


class Device(Base):
    __tablename__ = "devices"

    id = Column(String, primary_key=True)  # e.g. DEV-001
    name = Column(String, nullable=False)
    os_type = Column(String, nullable=False)  # "linux" | "windows"
    token_hash = Column(String, nullable=False)
    token_salt = Column(String, nullable=False)
    status = Column(String, default="pending")  # pending | connected | disconnected
    hostname = Column(String, nullable=True)
    os_details = Column(String, nullable=True)
    agent_version = Column(String, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=now)
    pending_scan = Column(Boolean, default=False)  # set True when user clicks "Start Scan"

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
    total_checks = Column(Integer, default=0)
    passed_checks = Column(Integer, default=0)
    failed_checks = Column(Integer, default=0)
    warning_checks = Column(Integer, default=0)
    error_checks = Column(Integer, default=0)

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
