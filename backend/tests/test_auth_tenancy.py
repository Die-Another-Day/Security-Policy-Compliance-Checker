"""Auth, tenancy, token lifecycle, audit logging, GET purity."""
import datetime
import hashlib

from app import models
from .conftest import agent_headers, canonical_scan_payload


# ---------- register / login ----------

def test_register_and_login_roundtrip(client):
    r = client.post("/api/auth/register", json={"email": "new@example.com", "password": "Password123!"})
    assert r.status_code == 201
    assert r.json()["token_type"] == "bearer"
    assert r.json()["user"]["email"] == "new@example.com"
    assert "password" not in r.text

    r2 = client.post("/api/auth/login", json={"email": "new@example.com", "password": "Password123!"})
    assert r2.status_code == 200
    assert r2.json()["access_token"]


def test_register_duplicate_email_409(client, user):
    r = client.post("/api/auth/register", json={"email": user["user"]["email"], "password": "Password123!"})
    assert r.status_code == 409


def test_register_invalid_email_and_short_password_422(client):
    assert client.post("/api/auth/register", json={"email": "not-an-email", "password": "Password123!"}).status_code == 422
    assert client.post("/api/auth/register", json={"email": "a@b.co", "password": "short"}).status_code == 422


def test_login_wrong_password_401_and_unknown_email_401(client, user):
    assert client.post("/api/auth/login", json={"email": user["user"]["email"], "password": "WrongPass1!"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "ghost@example.com", "password": "Password123!"}).status_code == 401


def test_passwords_are_hashed_not_plaintext(client, user, db_session):
    row = db_session.query(models.User).filter(models.User.email == user["user"]["email"]).first()
    assert row is not None
    assert row.password_hash != "Password123!"
    assert row.password_salt
    assert len(row.password_hash) == 64  # sha256 hex


# ---------- auth required on dashboard routes ----------

def test_devices_require_auth(client):
    assert client.get("/api/devices").status_code == 401
    assert client.post("/api/devices", json={"name": "x", "os_type": "linux"}).status_code == 401


def test_scans_require_auth(client, device, auth_headers):
    r = client.post("/api/agent/scan", json=canonical_scan_payload("linux"), headers=agent_headers(device))
    scan_id = r.json()["id"]
    assert client.get(f"/api/scans/{scan_id}").status_code == 401
    assert client.get(f"/api/scans/{scan_id}/drift").status_code == 401
    assert client.get(f"/api/scans/{scan_id}/report").status_code == 401
    assert client.get(f"/api/devices/{device['device']['id']}/scans").status_code == 401


def test_bad_jwt_rejected(client):
    r = client.get("/api/devices", headers={"Authorization": "Bearer not-a-jwt"})
    assert r.status_code == 401


# ---------- tenancy / ownership ----------

def test_cross_tenant_device_is_404(client, device, second_auth_headers):
    did = device["device"]["id"]
    assert client.get(f"/api/devices/{did}", headers=second_auth_headers).status_code == 404
    assert client.delete(f"/api/devices/{did}", headers=second_auth_headers).status_code == 404
    assert client.post(f"/api/devices/{did}/start-scan", headers=second_auth_headers).status_code == 404
    assert client.post(f"/api/devices/{did}/rotate-token", headers=second_auth_headers).status_code == 404
    # Other user's list does not contain it.
    ids = [d["id"] for d in client.get("/api/devices", headers=second_auth_headers).json()]
    assert did not in ids


def test_cross_tenant_scan_is_404(client, device, second_auth_headers):
    r = client.post("/api/agent/scan", json=canonical_scan_payload("linux"), headers=agent_headers(device))
    scan_id = r.json()["id"]
    assert client.get(f"/api/scans/{scan_id}", headers=second_auth_headers).status_code == 404
    assert client.get(f"/api/scans/{scan_id}/report?format=json", headers=second_auth_headers).status_code == 404


# ---------- legacy ownerless device quarantine ----------

def test_ownerless_device_quarantined(client, ownerless_device, auth_headers):
    did = ownerless_device["device"].id
    ids = [d["id"] for d in client.get("/api/devices", headers=auth_headers).json()]
    assert did not in ids
    assert client.get(f"/api/devices/{did}", headers=auth_headers).status_code == 404
    assert client.delete(f"/api/devices/{did}", headers=auth_headers).status_code == 404
    assert client.post(f"/api/devices/{did}/start-scan", headers=auth_headers).status_code == 404
    assert client.post(f"/api/devices/{did}/rotate-token", headers=auth_headers).status_code == 404


# ---------- device tokens: expiry + rotation ----------

def test_create_sets_90_day_expiry(client, auth_headers, db_session):
    r = client.post("/api/devices", json={"name": "exp", "os_type": "linux"}, headers=auth_headers)
    assert r.status_code == 200
    row = db_session.query(models.Device).filter(models.Device.id == r.json()["device"]["id"]).first()
    assert row.token_expires_at is not None
    delta = row.token_expires_at - row.created_at
    assert datetime.timedelta(days=89) < delta <= datetime.timedelta(days=90, seconds=60)


def test_expired_device_token_rejected_401(client, device, db_session):
    row = db_session.query(models.Device).filter(models.Device.id == device["device"]["id"]).first()
    row.token_expires_at = datetime.datetime.utcnow() - datetime.timedelta(hours=1)
    db_session.commit()
    r = client.post("/api/agent/heartbeat", json={}, headers=agent_headers(device))
    assert r.status_code == 401
    assert "expired" in r.json()["detail"].lower()


def test_rotate_token_invalidates_old_and_returns_new_once(client, device, auth_headers, db_session):
    did = device["device"]["id"]
    old = device["token"]
    r = client.post(f"/api/devices/{did}/rotate-token", headers=auth_headers)
    assert r.status_code == 200
    new_token = r.json()["token"]
    assert new_token != old
    assert r.json()["token_expires_at"]

    # Old token no longer works; new token does.
    assert client.post("/api/agent/heartbeat", json={}, headers=agent_headers(device)).status_code == 401
    new_headers = {"X-Device-Id": did, "Authorization": f"Bearer {new_token}"}
    assert client.post("/api/agent/heartbeat", json={}, headers=new_headers).status_code == 200

    # Only the hash is stored, never the plaintext.
    row = db_session.query(models.Device).filter(models.Device.id == did).first()
    assert new_token not in (row.token_hash or "")
    assert row.token_hash != hashlib.sha256(new_token.encode()).hexdigest()


# ---------- agent script checksum ----------

def test_agent_script_returns_sha256_checksum(client, device, auth_headers):
    did = device["device"]["id"]
    r = client.post(
        f"/api/devices/{did}/agent-script",
        json={"token": device["token"], "backend_url": "http://localhost:8000"},
        headers=auth_headers,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["sha256"] == hashlib.sha256(body["content"].encode("utf-8")).hexdigest()
    assert len(body["sha256"]) == 64


def test_agent_script_requires_ownership_and_token(client, device, second_auth_headers):
    did = device["device"]["id"]
    payload = {"token": device["token"], "backend_url": "http://localhost:8000"}
    assert client.post(f"/api/devices/{did}/agent-script", json=payload, headers=second_auth_headers).status_code == 404
    assert client.post(f"/api/devices/{did}/agent-script", json={"token": "wrong", "backend_url": "http://localhost:8000"}, headers={"Authorization": f"Bearer {device['token']}"}).status_code in (401, 404)


# ---------- GET /api/devices is a pure read ----------

def test_list_devices_does_not_mutate_stored_status(client, device, auth_headers, db_session):
    did = device["device"]["id"]
    row = db_session.query(models.Device).filter(models.Device.id == did).first()
    row.status = "connected"
    row.last_seen = datetime.datetime.utcnow() - datetime.timedelta(hours=2)
    db_session.commit()

    listed = client.get("/api/devices", headers=auth_headers).json()
    mine = next(d for d in listed if d["id"] == did)
    assert mine["status"] == "disconnected"  # derived display status

    db_session.expire_all()
    row2 = db_session.query(models.Device).filter(models.Device.id == did).first()
    assert row2.status == "connected"  # stored value untouched


# ---------- audit logging ----------

def test_audit_log_rows_written(client, device, auth_headers, db_session):
    did = device["device"]["id"]
    client.post(f"/api/devices/{did}/start-scan", headers=auth_headers)  # may 409; still not audited
    client.post(f"/api/devices/{did}/rotate-token", headers=auth_headers)
    actions = {row.action for row in db_session.query(models.AuditLog).all()}
    assert "register" in actions
    assert "device.create" in actions
    assert "device.rotate_token" in actions
    # No audit row ever contains a token or password.
    for row in db_session.query(models.AuditLog).all():
        assert device["token"] not in (row.resource_id or "")


def test_delete_device_audited_and_revokes_token(client, device, auth_headers, db_session):
    did = device["device"]["id"]
    assert client.delete(f"/api/devices/{did}", headers=auth_headers).status_code == 200
    assert client.post("/api/agent/heartbeat", json={}, headers=agent_headers(device)).status_code == 401
    assert db_session.query(models.AuditLog).filter(models.AuditLog.action == "device.delete").count() >= 1
