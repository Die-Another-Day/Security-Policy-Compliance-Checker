"""Shared fixtures: FastAPI TestClient against an in-memory SQLite DB."""
import datetime
import os
import sys

# Tests run from the repo root (`python -m pytest backend/tests`), so the
# backend/ package dir must be on sys.path for `import app...` to work.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app import models
from app.rules import checks_for_os

TEST_ENGINE = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=TEST_ENGINE)
Base.metadata.create_all(bind=TEST_ENGINE)


def _override_get_db():
    db = TestingSession()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = _override_get_db


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def db_session():
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()


def _register(client, email=None, password="Password123!"):
    # Unique email per call: the in-memory DB is shared across tests.
    if email is None:
        import uuid

        email = f"user-{uuid.uuid4().hex[:8]}@example.com"
    r = client.post("/api/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture()
def user(client):
    return _register(client)


@pytest.fixture()
def auth_headers(user):
    return {"Authorization": f"Bearer {user['access_token']}"}


@pytest.fixture()
def second_user(client):
    return _register(client)


@pytest.fixture()
def second_auth_headers(second_user):
    return {"Authorization": f"Bearer {second_user['access_token']}"}


@pytest.fixture()
def device(client, auth_headers):
    """An owned Linux device + its plaintext token (returned once)."""
    r = client.post(
        "/api/devices",
        json={"name": "test-linux", "os_type": "linux"},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture()
def windows_device(client, auth_headers):
    r = client.post(
        "/api/devices",
        json={"name": "test-windows", "os_type": "windows"},
        headers=auth_headers,
    )
    assert r.status_code == 200, r.text
    return r.json()


def agent_headers(device_payload):
    return {
        "X-Device-Id": device_payload["device"]["id"],
        "Authorization": f"Bearer {device_payload['token']}",
    }


def canonical_scan_payload(os_type, status_map=None, junk_strings=False):
    """A complete canonical submission for one OS.

    status_map: {check_id: status} overrides (default all "pass").
    junk_strings: if True, send bogus title/severity/category to prove
    the server overwrites them from the registry.
    """
    status_map = status_map or {}
    results = []
    for c in checks_for_os(os_type):
        results.append({
            "category": "JUNK" if junk_strings else c["category"],
            "check_id": c["check_id"],
            "title": "JUNK TITLE" if junk_strings else c["title"],
            "severity": "low" if junk_strings else c["severity"],
            "status": status_map.get(c["check_id"], "pass"),
            "expected": "expected",
            "actual": "actual",
        })
    return {"hostname": "test-host", "results": results}


@pytest.fixture()
def ownerless_device(db_session):
    """Legacy device with owner_id NULL (quarantined)."""
    from app.security import generate_token, hash_token, new_salt, token_expiry_from

    token = generate_token()
    salt = new_salt()
    d = models.Device(
        id="DEV-999",
        name="legacy-box",
        os_type="linux",
        token_hash=hash_token(token, salt),
        token_salt=salt,
        token_expires_at=token_expiry_from(datetime.datetime.utcnow()),
        owner_id=None,
        status="pending",
    )
    db_session.add(d)
    db_session.commit()
    return {"device": d, "token": token}
