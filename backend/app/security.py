import datetime
import hashlib
import hmac
import os
import secrets

import jwt
from fastapi import Header, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from .database import get_db
from .models import Device, User

# ---------------------------------------------------------------------------
# Device tokens (agent <-> backend)
# ---------------------------------------------------------------------------

TOKEN_TTL_DAYS = 90
DEVICE_TOKEN_ITERATIONS = 100_000


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", token.encode(), salt.encode(), DEVICE_TOKEN_ITERATIONS).hex()


def new_salt() -> str:
    return secrets.token_hex(16)


def verify_token(token: str, salt: str, token_hash: str) -> bool:
    candidate = hash_token(token, salt)
    return hmac.compare_digest(candidate, token_hash)


def token_expiry_from(moment: datetime.datetime) -> datetime.datetime:
    return moment + datetime.timedelta(days=TOKEN_TTL_DAYS)


def get_device_from_auth(
    authorization: str = Header(None),
    x_device_id: str = Header(None, alias="X-Device-Id"),
    db: Session = Depends(get_db),
) -> Device:
    """
    Agents authenticate with:
        X-Device-Id: DEV-001
        Authorization: Bearer <token>
    Expired tokens (token_expires_at in the past) are rejected with 401.
    Legacy devices with no expiry recorded are treated as expired:
    re-register the device to get a fresh token.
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
    if device.token_expires_at is None or device.token_expires_at <= datetime.datetime.utcnow():
        raise HTTPException(status_code=401, detail="Device token expired; rotate or re-register the device")
    return device


# ---------------------------------------------------------------------------
# User passwords (dashboard users)
# ---------------------------------------------------------------------------

PASSWORD_ITERATIONS = 200_000


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PASSWORD_ITERATIONS).hex()


def verify_password(password: str, salt: str, password_hash: str) -> bool:
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, password_hash)


# ---------------------------------------------------------------------------
# JWT (dashboard users)
# ---------------------------------------------------------------------------

ACCESS_TOKEN_TTL_HOURS = 24
JWT_ALGORITHM = "HS256"

# Dev-only fallback. NEVER use this value in production: set JWT_SECRET
# to a long random secret in the environment. The fallback exists solely
# so local development works with zero configuration.
_DEV_FALLBACK_SECRET = "dev-only-insecure-secret-change-me"
JWT_SECRET = os.environ.get("JWT_SECRET") or _DEV_FALLBACK_SECRET
if os.environ.get("JWT_SECRET") is None:
    import warnings
    warnings.warn(
        "JWT_SECRET is not set; using an insecure dev-only fallback. "
        "Set JWT_SECRET to a long random value before any real deployment.",
        UserWarning,
        stacklevel=2,
    )


def create_access_token(user_id: str) -> str:
    now = datetime.datetime.utcnow()
    payload = {
        "sub": user_id,
        "iat": now,
        "exp": now + datetime.timedelta(hours=ACCESS_TOKEN_TTL_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> str:
    """Return the user id (sub) or raise 401 for any invalid/expired token."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Access token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid access token")
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid access token")
    return user_id


_bearer = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Missing or malformed Authorization header")
    user_id = decode_access_token(credentials.credentials)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="Unknown user")
    return user


# ---------------------------------------------------------------------------
# Tenancy helpers
# ---------------------------------------------------------------------------

def get_owned_device(db: Session, device_id: str, user: User) -> Device:
    """
    Fetch a device only if it belongs to `user`. Ownerless (legacy)
    devices are quarantined: they are invisible to every user and raise
    404 here, exactly like a device that does not exist.
    """
    device = (
        db.query(Device)
        .filter(Device.id == device_id, Device.owner_id == user.id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


def display_status(device: Device) -> str:
    """Derived (never persisted) liveness: 'connected' decays to
    'disconnected' 60s after the last heartbeat. Pure computation —
    calling it must never write to the database."""
    if device.status == "connected":
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(seconds=60)
        if not device.last_seen or device.last_seen < cutoff:
            return "disconnected"
    return device.status
