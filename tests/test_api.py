
from fastapi.testclient import TestClient

from app.api.main import app


client = TestClient(app)


def test_health():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_status():
    response = client.get("/status")

    assert response.status_code == 200

    data = response.json()

    assert "threat_level" in data
    assert "score" in data
    assert 0 <= data["score"] <= 100


def test_events():
    response = client.get("/events")

    assert response.status_code == 200
    assert "events" in response.json()


def test_alerts():
    response = client.get("/alerts")

    assert response.status_code == 200
    assert "alerts" in response.json()


def test_reports():
    response = client.get("/reports")

    assert response.status_code == 200
    assert "reports" in response.json()


def test_settings():
    response = client.get("/settings")

    assert response.status_code == 200
    assert response.json()["simulation_mode"] is True


def test_simulation_cannot_be_disabled():
    response = client.post(
        "/settings",
        json={"simulation_mode": False}
    )

    assert response.status_code == 400


def test_manual_scan():
    response = client.post("/scan")

    assert response.status_code == 200
    assert "result" in response.json()
#python -m pytest tests/test_api.py -v