import datetime
import hashlib
import itertools

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from .. import models, schemas
from ..models import log_audit
from ..security import (
    generate_token,
    get_current_user,
    get_owned_device,
    display_status,
    hash_token,
    new_salt,
    token_expiry_from,
    verify_token,
)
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


def _device_out(device: models.Device) -> schemas.DeviceOut:
    """DeviceOut with the derived (never persisted) display status."""
    out = schemas.DeviceOut.model_validate(device)
    return out.model_copy(update={"status": display_status(device)})


@router.post("", response_model=schemas.DeviceCreateResponse)
def create_device(
    payload: schemas.DeviceCreate,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    device_id = _next_device_id(db)
    token = generate_token()
    salt = new_salt()

    device = models.Device(
        id=device_id,
        name=payload.name,
        os_type=payload.os_type,
        token_hash=hash_token(token, salt),
        token_salt=salt,
        token_expires_at=token_expiry_from(datetime.datetime.utcnow()),
        owner_id=user.id,
        status="pending",
    )
    db.add(device)
    db.flush()
    log_audit(db, "device.create", resource_type="device", resource_id=device.id, user_id=user.id)
    db.commit()
    db.refresh(device)

    return schemas.DeviceCreateResponse(device=_device_out(device), token=token)


@router.get("", response_model=list[schemas.DeviceOut])
def list_devices(
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # Pure read: the displayed status is derived from last_seen at
    # response time and is never written back to the database.
    # Ownerless (legacy) devices are quarantined and never listed.
    devices = (
        db.query(models.Device)
        .filter(models.Device.owner_id == user.id)
        .order_by(models.Device.created_at.desc())
        .all()
    )
    return [_device_out(d) for d in devices]


@router.get("/{device_id}", response_model=schemas.DeviceOut)
def get_device(
    device_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    device = get_owned_device(db, device_id, user)
    return _device_out(device)


@router.delete("/{device_id}")
def delete_device(
    device_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    device = get_owned_device(db, device_id, user)
    log_audit(db, "device.delete", resource_type="device", resource_id=device.id, user_id=user.id)
    db.delete(device)
    db.commit()
    return {"detail": "Device removed"}


@router.post("/{device_id}/rotate-token", response_model=schemas.DeviceRotateResponse)
def rotate_token(
    device_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Revokes the current device token and issues a fresh one, valid for
    90 days. The new plaintext token is returned exactly once, here;
    only its hash is stored. Rotating (or deleting the device) is the
    revocation mechanism for a leaked token.
    """
    device = get_owned_device(db, device_id, user)
    token = generate_token()
    salt = new_salt()
    device.token_hash = hash_token(token, salt)
    device.token_salt = salt
    device.token_expires_at = token_expiry_from(datetime.datetime.utcnow())
    log_audit(db, "device.rotate_token", resource_type="device", resource_id=device.id, user_id=user.id)
    db.commit()
    db.refresh(device)
    return schemas.DeviceRotateResponse(
        device=_device_out(device),
        token=token,
        token_expires_at=device.token_expires_at,
    )


class AgentScriptRequest(schemas.BaseModel):
    token: str
    backend_url: str = "http://localhost:8000"


@router.post("/{device_id}/agent-script")
def get_agent_script(
    device_id: str,
    payload: AgentScriptRequest,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Generates a ready-to-run agent script with the device's credentials
    pre-embedded. Requires the plaintext token (only ever known to the
    browser that just created the device) so the backend never needs to
    store tokens in reversible form, plus ownership of the device.
    The response includes a SHA256 checksum of the generated script so
    the download can be verified before running it.
    """
    device = get_owned_device(db, device_id, user)
    if not verify_token(payload.token, device.token_salt, device.token_hash):
        raise HTTPException(status_code=401, detail="Invalid token")

    script = build_agent_script(
        os_type=device.os_type,
        device_id=device.id,
        token=payload.token,
        backend_url=payload.backend_url,
    )
    filename = "agent_linux.py" if device.os_type == "linux" else "agent_windows.py"
    checksum = hashlib.sha256(script.encode("utf-8")).hexdigest()
    return {"filename": filename, "content": script, "sha256": checksum}


@router.post("/{device_id}/start-scan")
def start_scan(
    device_id: str,
    user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Called by the web UI. Flags the device so the agent picks up a scan
    request on its next heartbeat (agents poll every few seconds).
    """
    device = get_owned_device(db, device_id, user)
    if display_status(device) != "connected":
        raise HTTPException(status_code=409, detail="Device is not connected")
    device.pending_scan = True
    log_audit(db, "scan.start", resource_type="device", resource_id=device.id, user_id=user.id)
    db.commit()
    return {"detail": "Scan requested. The agent will begin shortly."}
