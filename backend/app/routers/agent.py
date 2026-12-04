import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from .. import models, schemas
from ..rules import CONTROL_SET_VERSION, canonical_check, canonical_ids_for_os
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
    # --- C1: enforce the canonical control set for this device's OS ---
    canonical_ids = canonical_ids_for_os(device.os_type)
    submitted_ids = [r.check_id for r in payload.results]

    unknown = sorted({cid for cid in submitted_ids if cid not in canonical_ids})
    if unknown:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown check_id(s) for os '{device.os_type}': {', '.join(unknown)}",
        )
    duplicates = sorted({cid for cid in submitted_ids if submitted_ids.count(cid) > 1})
    if duplicates:
        raise HTTPException(
            status_code=422,
            detail=f"Duplicate check_id(s) in submission: {', '.join(duplicates)}",
        )
    missing = sorted(canonical_ids - set(submitted_ids))
    if missing:
        raise HTTPException(
            status_code=422,
            detail=f"Missing canonical check(s) for os '{device.os_type}': {', '.join(missing)}",
        )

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
        control_set_version=CONTROL_SET_VERSION,
    )
    db.add(scan)
    db.flush()  # get scan.id

    # Canonical fields (title/severity/category/reference/remediation)
    # come from the server registry, never from the agent's strings.
    # Only expected/actual (the agent's observed evidence) are trusted.
    for r in payload.results:
        canonical = canonical_check(r.check_id)
        cr = models.CheckResult(
            scan_id=scan.id,
            category=canonical["category"],
            check_id=r.check_id,
            title=canonical["title"],
            severity=canonical["severity"],
            status=r.status,
            expected=r.expected,
            actual=r.actual,
            remediation=canonical["remediation"],
            reference=canonical["reference"],
        )
        db.add(cr)

    # Score against the FULL canonical set for this OS: only "pass"
    # earns credit; warn/error/fail/unevaluated earn 0.
    score, risk, counts = score_results(payload.results, os_type=device.os_type)

    scan.total_checks = counts["total"]
    scan.passed_checks = counts["pass"]
    scan.failed_checks = counts["fail"]
    scan.warning_checks = counts["warn"]
    scan.error_checks = counts["error"]
    scan.unevaluated_checks = counts["unevaluated"]
    scan.overall_score = score
    scan.risk_level = risk

    db.commit()
    db.refresh(scan)
    return scan
