import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.initial_data import init_db
from app.main import app


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    db = SessionLocal()
    init_db(db)
    db.close()

@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_health_check(client):
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert "Panthera onca" in data["system"]

def test_login_success(client):
    response = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "admin", "password": "PantheraSec2027!"}
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["role"] == "admin"
    assert data["token_type"] == "bearer"

def test_login_invalid_password(client):
    response = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "admin", "password": "WrongPassword123!"}
    )
    assert response.status_code == 401

def test_passkey_login(client):
    response = client.post(
        "/api/v1/auth/passkey-login",
        json={
            "credential_id": "FIDO2-CREDENTIAL-MOCK-2027",
            "client_data_json": "eyJjaGFsbGVuZ2UiOiAiZXhhbXBsZSJ9",
            "authenticator_data": "SZYN5YgOJGh0NBcPZHZgOn4/ghmqChytX0ICSoY2o9kBAAAAAg==",
            "signature": "MEQCIBY3N6pY..."
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
