import hashlib
import hmac
import os
import secrets

from fastapi import Header, HTTPException, Depends
from sqlalchemy.orm import Session

from .database import get_db
from .models import Device


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", token.encode(), salt.encode(), 100_000).hex()


def new_salt() -> str:
    return secrets.token_hex(16)


def verify_token(token: str, salt: str, token_hash: str) -> bool:
    candidate = hash_token(token, salt)
    return hmac.compare_digest(candidate, token_hash)


def get_device_from_auth(
    authorization: str = Header(None),
    x_device_id: str = Header(None, alias="X-Device-Id"),
    db: Session = Depends(get_db),
) -> Device:
    """
    Agents authenticate with:
        X-Device-Id: DEV-001
        Authorization: Bearer <token>
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing or malformed Authorization header")
    if not x_device_id:
        raise HTTPException(status_code=401, detail="Missing X-Device-Id header")

    token = authorization.split(" ", 1)[1].strip()
    device = db.query(Device).filter(Device.id == x_device_id).first()
    if not device:
        raise HTTPException(status_code=401, detail="Unknown device")
    if not verify_token(token, device.token_salt, device.token_hash):
        raise HTTPException(status_code=401, detail="Invalid agent token")
    return device
