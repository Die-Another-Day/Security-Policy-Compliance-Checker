"""Dashboard user authentication: register + login, JWT (HS256, 24h)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from .. import models, schemas
from ..models import log_audit
from ..security import (
    create_access_token,
    hash_password,
    new_salt,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register", response_model=schemas.AuthResponse, status_code=201)
def register(payload: schemas.UserRegister, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(models.User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists")

    salt = new_salt()
    user = models.User(
        email=payload.email,
        password_hash=hash_password(payload.password, salt),
        password_salt=salt,
    )
    db.add(user)
    db.flush()
    log_audit(db, "register", resource_type="user", resource_id=user.id, user_id=user.id)
    db.commit()
    db.refresh(user)

    return schemas.AuthResponse(
        access_token=create_access_token(user.id),
        user=schemas.UserOut.model_validate(user),
    )


@router.post("/login", response_model=schemas.AuthResponse)
def login(payload: schemas.UserLogin, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_salt, user.password_hash):
        # Same message either way: do not reveal whether the email exists.
        raise HTTPException(status_code=401, detail="Invalid email or password")

    log_audit(db, "login", resource_type="user", resource_id=user.id, user_id=user.id)
    db.commit()

    return schemas.AuthResponse(
        access_token=create_access_token(user.id),
        user=schemas.UserOut.model_validate(user),
    )
