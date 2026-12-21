import os
import tempfile
import pytest
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import app as auth_app


@pytest.fixture
def client():
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    auth_app.DB_PATH = db_path
    auth_app.app.config["TESTING"] = True
    auth_app.init_db()
    with auth_app.app.test_client() as client:
        yield client
    os.close(db_fd)
    os.unlink(db_path)


def test_health(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.get_json()["status"] == "ok"


def test_valid_admin_login(client):
    res = client.post("/api/auth/login", json={"email": "admin@example.com", "password": "Admin@123", "rememberMe": True})
    assert res.status_code == 200
    data = res.get_json()
    assert "token" in data
    assert data["user"]["role"] == "admin"


def test_invalid_password(client):
    res = client.post("/api/auth/login", json={"email": "admin@example.com", "password": "WrongPassword"})
    assert res.status_code == 401
    assert "Invalid email or password" in res.get_json()["error"]


def test_lockout_after_five_attempts(client):
    for _ in range(4):
        res = client.post("/api/auth/login", json={"email": "user@example.com", "password": "WrongPassword"})
        assert res.status_code == 401
    res = client.post("/api/auth/login", json={"email": "user@example.com", "password": "WrongPassword"})
    assert res.status_code == 429
    assert res.get_json()["locked"] is True


def test_protected_route_requires_token(client):
    res = client.get("/api/dashboard/summary")
    assert res.status_code == 401


def test_protected_route_with_token(client):
    login_res = client.post("/api/auth/login", json={"email": "admin@example.com", "password": "Admin@123"})
    token = login_res.get_json()["token"]
    res = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.get_json()["role"] == "admin"
