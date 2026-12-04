from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse, HTMLResponse, JSONResponse
from sqlalchemy.orm import Session
import io

from ..database import get_db
from .. import models, schemas
from ..reports import build_pdf_report, build_html_report
from ..security import get_current_user, get_owned_device

router = APIRouter(prefix="/api", tags=["scans"])


def _owned_scan(db: Session, scan_id: str, user: models.User) -> models.Scan:
    """Fetch a scan only if its device belongs to `user` (404 otherwise)."""
    scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    get_owned_device(db, scan.device_id, user)
    return scan


@router.get("/devices/{device_id}/scans", response_model=list[schemas.ScanOut])
def list_scans(
    device_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    device = get_owned_device(db, device_id, user)
    return (
        db.query(models.Scan)
        .filter(models.Scan.device_id == device.id)
        .order_by(models.Scan.started_at.desc())
        .all()
    )


@router.get("/scans/{scan_id}", response_model=schemas.ScanDetailOut)
def get_scan(
    scan_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return _owned_scan(db, scan_id, user)


@router.get("/scans/{scan_id}/drift", response_model=schemas.DriftOut)
def get_drift(
    scan_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Compares this scan to the previous completed scan on the same device
    and reports which checks regressed or improved. This is the
    'configuration drift' feature that turns one-off scans into an
    ongoing compliance posture history.
    """
    scan = _owned_scan(db, scan_id, user)

    previous = (
        db.query(models.Scan)
        .filter(
            models.Scan.device_id == scan.device_id,
            models.Scan.status == "completed",
            models.Scan.started_at < scan.started_at,
        )
        .order_by(models.Scan.started_at.desc())
        .first()
    )

    if not previous:
        return schemas.DriftOut(previous_scan_id=None, current_scan_id=scan.id, score_delta=None, changes=[])

    prev_map = {r.check_id: r for r in previous.results}
    changes = []
    for r in scan.results:
        prev = prev_map.get(r.check_id)
        if prev and prev.status != r.status:
            rank = {"pass": 2, "warn": 1, "fail": 0, "error": 0, "unevaluated": 0}
            change = "improved" if rank.get(r.status, 0) > rank.get(prev.status, 0) else "regressed"
            changes.append(schemas.DriftItem(
                check_id=r.check_id,
                title=r.title,
                category=r.category,
                severity=r.severity,
                previous_status=prev.status,
                current_status=r.status,
                change=change,
            ))

    score_delta = None
    if scan.overall_score is not None and previous.overall_score is not None:
        score_delta = round(scan.overall_score - previous.overall_score, 1)

    return schemas.DriftOut(
        previous_scan_id=previous.id,
        current_scan_id=scan.id,
        score_delta=score_delta,
        changes=changes,
    )


@router.get("/scans/{scan_id}/report")
def export_report(
    scan_id: str,
    format: str = "json",
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _owned_scan(db, scan_id, user)
    device = db.query(models.Device).filter(models.Device.id == scan.device_id).first()

    fmt = format.lower()
    if fmt == "json":
        data = schemas.ScanDetailOut.model_validate(scan).model_dump(mode="json")
        data["device"] = schemas.DeviceOut.model_validate(device).model_dump(mode="json")
        return JSONResponse(content=data)

    if fmt == "html":
        html = build_html_report(scan, device)
        return HTMLResponse(content=html)

    if fmt == "pdf":
        pdf_bytes = build_pdf_report(scan, device)
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="compliance-report-{scan.id[:8]}.pdf"'},
        )

    raise HTTPException(status_code=400, detail="format must be one of: json, html, pdf")
