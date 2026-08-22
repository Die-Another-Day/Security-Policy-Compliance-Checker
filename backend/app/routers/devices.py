import datetime
import itertools

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from .. import models, schemas
from ..security import generate_token, hash_token, new_salt, verify_token
from ..agent_builder import build_agent_script

router = APIRouter(prefix="/api/devices", tags=["devices"])

_counter = itertools.count(1)


def _next_device_id(db: Session) -> str:
    existing = db.query(models.Device).count()
    n = existing + 1
    candidate = f"DEV-{n:03d}"
    while db.query(models.Device).filter(models.Device.id == candidate).first():
        n += 1
        candidate = f"DEV-{n:03d}"
    return candidate


@router.post("", response_model=schemas.DeviceCreateResponse)
def create_device(payload: schemas.DeviceCreate, db: Session = Depends(get_db)):
    device_id = _next_device_id(db)
    token = generate_token()
    salt = new_salt()

    device = models.Device(
        id=device_id,
        name=payload.name,
        os_type=payload.os_type,
        token_hash=hash_token(token, salt),
        token_salt=salt,
        status="pending",
    )
    db.add(device)
    db.commit()
    db.refresh(device)

    return schemas.DeviceCreateResponse(device=device, token=token)


@router.get("", response_model=list[schemas.DeviceOut])
def list_devices(db: Session = Depends(get_db)):
    devices = db.query(models.Device).order_by(models.Device.created_at.desc()).all()
    # Mark devices "disconnected" if no heartbeat for 60s
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(seconds=60)
    for d in devices:
        if d.status == "connected" and (not d.last_seen or d.last_seen < cutoff):
            d.status = "disconnected"
    db.commit()
    return devices


@router.get("/{device_id}", response_model=schemas.DeviceOut)
def get_device(device_id: str, db: Session = Depends(get_db)):
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


@router.delete("/{device_id}")
def delete_device(device_id: str, db: Session = Depends(get_db)):
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    db.delete(device)
    db.commit()
    return {"detail": "Device removed"}


class AgentScriptRequest(schemas.BaseModel):
    token: str
    backend_url: str = "http://localhost:8000"


@router.post("/{device_id}/agent-script")
def get_agent_script(device_id: str, payload: AgentScriptRequest, db: Session = Depends(get_db)):
    """
    Generates a ready-to-run agent script with the device's credentials
    pre-embedded. Requires the plaintext token (only ever known to the
    browser that just created the device) so the backend never needs to
    store tokens in reversible form.
    """
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    if not verify_token(payload.token, device.token_salt, device.token_hash):
        raise HTTPException(status_code=401, detail="Invalid token")

    script = build_agent_script(
        os_type=device.os_type,
        device_id=device.id,
        token=payload.token,
        backend_url=payload.backend_url,
    )
    filename = "agent_linux.py" if device.os_type == "linux" else "agent_windows.py"
    return {"filename": filename, "content": script}


@router.post("/{device_id}/start-scan")
def start_scan(device_id: str, db: Session = Depends(get_db)):
    """
    Called by the web UI. Flags the device so the agent picks up a scan
    request on its next heartbeat (agents poll every few seconds).
    """
    device = db.query(models.Device).filter(models.Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    if device.status != "connected":
        raise HTTPException(status_code=409, detail="Device is not connected")
    device.pending_scan = True
    db.commit()
    return {"detail": "Scan requested. The agent will begin shortly."}
