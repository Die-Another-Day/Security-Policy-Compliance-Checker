import datetime

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from .. import models, schemas
from ..security import get_device_from_auth
from ..scoring import score_results

router = APIRouter(prefix="/api/agent", tags=["agent"])


@router.post("/heartbeat", response_model=schemas.AgentHeartbeatResponse)
def heartbeat(
    payload: schemas.AgentHeartbeat,
    device: models.Device = Depends(get_device_from_auth),
    db: Session = Depends(get_db),
):
    device.status = "connected"
    device.last_seen = datetime.datetime.utcnow()
    if payload.hostname:
        device.hostname = payload.hostname
    if payload.os_details:
        device.os_details = payload.os_details
    if payload.agent_version:
        device.agent_version = payload.agent_version

    scan_requested = device.pending_scan
    db.commit()

    return schemas.AgentHeartbeatResponse(status="connected", scan_requested=scan_requested)


@router.post("/scan", response_model=schemas.ScanOut)
def submit_scan(
    payload: schemas.ScanSubmit,
    device: models.Device = Depends(get_device_from_auth),
    db: Session = Depends(get_db),
):
    if payload.hostname:
        device.hostname = payload.hostname
    if payload.os_details:
        device.os_details = payload.os_details
    if payload.agent_version:
        device.agent_version = payload.agent_version
    device.status = "connected"
    device.last_seen = datetime.datetime.utcnow()
    device.pending_scan = False

    scan = models.Scan(
        device_id=device.id,
        status="completed",
        completed_at=datetime.datetime.utcnow(),
    )
    db.add(scan)
    db.flush()  # get scan.id

    passed = failed = warned = errored = 0
    for r in payload.results:
        cr = models.CheckResult(
            scan_id=scan.id,
            category=r.category,
            check_id=r.check_id,
            title=r.title,
            severity=r.severity,
            status=r.status,
            expected=r.expected,
            actual=r.actual,
            remediation=r.remediation,
            reference=r.reference,
        )
        db.add(cr)
        if r.status == "pass":
            passed += 1
        elif r.status == "fail":
            failed += 1
        elif r.status == "warn":
            warned += 1
        else:
            errored += 1

    score, risk = score_results(payload.results)

    scan.total_checks = len(payload.results)
    scan.passed_checks = passed
    scan.failed_checks = failed
    scan.warning_checks = warned
    scan.error_checks = errored
    scan.overall_score = score
    scan.risk_level = risk

    db.commit()
    db.refresh(scan)
    return scan
