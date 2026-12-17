
from fastapi.testclient import TestClient

from app.api.main import app
import tempfile
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.models import Base, Incident, Alert
import app.api.main as api

client = TestClient(app)


def test_close_incident_endpoint_isolated():
    with tempfile.TemporaryDirectory(prefix="rdrs_api_test_") as temp:
        database_path = Path(temp) / "test_api.db"

        engine = create_engine(
            f"sqlite:///{database_path.as_posix()}",
            connect_args={"check_same_thread": False}
        )

        TestSessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=engine
        )

        Base.metadata.create_all(bind=engine)

        db = TestSessionLocal()

        try:
            open_incident = Incident(
                level="CRITICAL",
                score=90,
                status="OPEN"
            )

            closed_incident = Incident(
                level="CRITICAL",
                score=85,
                status="CLOSED"
            )

            db.add_all([open_incident, closed_incident])
            db.commit()

            linked_alert = Alert(
                level="CRITICAL",
                score=90,
                message="Test alert linked to incident",
                status="OPEN",
                incident_id=open_incident.id
            )

            db.add(linked_alert)
            db.commit()

            alert_id = linked_alert.id

            open_id = open_incident.id
            closed_id = closed_incident.id

        finally:
            db.close()

        try:
            with patch.object(api, "SessionLocal", TestSessionLocal):

                # Case 1: Close an existing OPEN incident.
                response = client.patch(
                    f"/incidents/{open_id}/close"
                )

                assert response.status_code == 200
                assert response.json()["status"] == "CLOSED"

                # Verify the change was saved.
                db = TestSessionLocal()
                try:
                    saved = db.query(Incident).filter(
                        Incident.id == open_id
                    ).first()

                    saved_alert = db.query(Alert).filter(
                        Alert.id == alert_id
                    ).first()

                    assert saved.status == "CLOSED"
                    assert saved.closed_at is not None
                    assert saved_alert.status == "CLOSED"
                finally:
                    db.close()

                # Case 2: Request a nonexistent incident.
                response = client.patch(
                    "/incidents/999999/close"
                )

                assert response.status_code == 404

                # Case 3: Close an already CLOSED incident.
                response = client.patch(
                    f"/incidents/{closed_id}/close"
                )

                assert response.status_code == 409

        finally:
            engine.dispose()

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