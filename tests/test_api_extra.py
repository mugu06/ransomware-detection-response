import yaml
import pytest

from fastapi.testclient import TestClient
from app.api import main as api
import tempfile
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.models import Base, Incident, Alert

client = TestClient(api.app)


def test_dashboard_returns_page():
    response = client.get("/")
    assert response.status_code == 200


def test_events_rejects_invalid_date_range():
    response = client.get(
        "/events",
        params={
            "start_date": "2026-12-10T00:00:00",
            "end_date": "2026-12-01T00:00:00",
        },
    )
    assert response.status_code == 400


def test_scores_clamps_limit():
    response = client.get("/scores", params={"limit": 999})
    assert response.status_code == 200
    assert len(response.json()["scores"]) <= 200


def test_incidents_supports_filters():
    response = client.get(
        "/incidents",
        params={"level": "critical", "status": "open"},
    )
    assert response.status_code == 200
    assert "incidents" in response.json()


def test_reports_filters_and_ignores_other_files(tmp_path, monkeypatch):
    (tmp_path / "sample.json").write_text("{}", encoding="utf-8")
    (tmp_path / "sample.csv").write_text("id,value\n1,2\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignore", encoding="utf-8")

    monkeypatch.setattr(
        api, "load_config",
        lambda: {"reports_dir": str(tmp_path)},
    )

    response = client.get("/reports", params={"format": "csv"})

    assert response.status_code == 200
    reports = response.json()["reports"]
    assert len(reports) == 1
    assert reports[0]["name"] == "sample.csv"


def test_reports_rejects_invalid_date_range():
    response = client.get(
        "/reports",
        params={
            "start_date": "2026-12-10T00:00:00",
            "end_date": "2026-12-01T00:00:00",
        },
    )
    assert response.status_code == 400


def test_download_report_validates_filename_and_extension(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        api, "load_config",
        lambda: {"reports_dir": str(tmp_path)},
    )

    invalid_extension = client.get("/reports/download/notes.txt")
    assert invalid_extension.status_code == 400

    missing_file = client.get("/reports/download/missing.json")
    assert missing_file.status_code == 404


def test_download_report_returns_file(tmp_path, monkeypatch):
    report = tmp_path / "sample.json"
    report.write_text('{"result": "ok"}', encoding="utf-8")

    monkeypatch.setattr(
        api, "load_config",
        lambda: {"reports_dir": str(tmp_path)},
    )

    response = client.get("/reports/download/sample.json")

    assert response.status_code == 200
    assert response.json() == {"result": "ok"}


def test_manual_scan_returns_error_when_analysis_fails(monkeypatch):
    monkeypatch.setattr(api, "analyze_threat", lambda: None)

    response = client.post("/scan")

    assert response.status_code == 500


def test_settings_rejects_unsupported_threshold(monkeypatch):
    response = client.post(
        "/settings",
        json={"thresholds": {"unknown_setting": 10}},
    )
    assert response.status_code == 400


def test_settings_rejects_negative_threshold(monkeypatch):
    response = client.post(
        "/settings",
        json={"thresholds": {"entropy": -1}},
    )
    assert response.status_code == 400


def test_settings_update_uses_temporary_config(tmp_path, monkeypatch):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "simulation_mode: true\nanalysis_window_seconds: 60\nthresholds: {}\n",
        encoding="utf-8",
    )

    config = {
        "analysis_window_seconds": 60,
        "thresholds": {},
        "simulation_mode": True,
        "watch_paths": ["data/sandbox"],
    }

    monkeypatch.setattr(api, "CONFIG_PATH", config_path)
    monkeypatch.setattr(api, "load_config", lambda: config)

    response = client.post(
        "/settings",
        json={
            "analysis_window_seconds": 120,
            "thresholds": {"entropy": 7.5},
        },
    )

    assert response.status_code == 200

    saved = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert saved["analysis_window_seconds"] == 120
    assert saved["thresholds"]["entropy"] == 7.5
    assert saved["simulation_mode"] is True


def test_settings_rejects_invalid_analysis_window():
    response = client.post(
        "/settings",
        json={"analysis_window_seconds": 5},
    )
    assert response.status_code == 422


class FakeReportQuery:
    def __init__(self, record):
        self.record = record

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return self.record


class FakeReportSession:
    def __init__(self, record):
        self.record = record
        self.closed = False

    def query(self, *args, **kwargs):
        return FakeReportQuery(self.record)

    def close(self):
        self.closed = True


def test_generate_threat_score_reports_success(tmp_path, monkeypatch):
    from types import SimpleNamespace

    score = SimpleNamespace(
        id=98765,
        score=40,
        level="WARNING",
        timestamp="2026-12-17T10:00:00",
        modifications=3,
        renames=0,
        entropy=6.5,
        cpu_spike=0.0,
        unknown_process=0,
        signals='{"modifications": 3}',
    )

    session = FakeReportSession(score)
    monkeypatch.setattr(api, "SessionLocal", lambda: session)
    monkeypatch.setattr(
        api,
        "generate_json_report",
        lambda data: str(tmp_path / "test_report.json"),
    )
    monkeypatch.setattr(
        api,
        "generate_csv_report",
        lambda data: str(tmp_path / "test_report.csv"),
    )

    response = client.post(
        "/reports/generate",
        json={"score_id": 98765},
    )

    assert response.status_code == 200
    assert response.json()["score_id"] == 98765
    assert response.json()["reports"]["json"] == "test_report.json"
    assert response.json()["reports"]["csv"] == "test_report.csv"
    assert session.closed is True


def test_generate_threat_score_reports_missing_score(monkeypatch):
    session = FakeReportSession(None)
    monkeypatch.setattr(api, "SessionLocal", lambda: session)

    response = client.post(
        "/reports/generate",
        json={"score_id": 98765},
    )

    assert response.status_code == 404
    assert session.closed is True


def test_generate_threat_score_reports_generation_error(monkeypatch):
    from types import SimpleNamespace

    score = SimpleNamespace(
        id=98765,
        score=40,
        level="WARNING",
        timestamp="2026-12-17T10:00:00",
        modifications=3,
        renames=0,
        entropy=6.5,
        cpu_spike=0.0,
        unknown_process=0,
        signals='{"modifications": 3}',
    )

    session = FakeReportSession(score)
    monkeypatch.setattr(api, "SessionLocal", lambda: session)
    monkeypatch.setattr(
        api,
        "generate_json_report",
        lambda data: (_ for _ in ()).throw(
            RuntimeError("Simulated report failure")
        ),
    )

    response = client.post(
        "/reports/generate",
        json={"score_id": 98765},
    )

    assert response.status_code == 500
    assert "Report generation failed" in response.json()["detail"]
    assert session.closed is True


def test_lifespan_starts_with_valid_configuration(monkeypatch):
    import asyncio

    monkeypatch.setattr(api, "init_db", lambda: None)
    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {
            "watch_paths": ["data/sandbox"],
            "simulation_mode": True,
        },
    )

    async def run_lifespan():
        async with api.lifespan(api.app):
            return True

    assert asyncio.run(run_lifespan()) is True


def test_lifespan_rejects_empty_watch_paths(monkeypatch):
    import asyncio

    monkeypatch.setattr(api, "init_db", lambda: None)
    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {
            "watch_paths": [],
            "simulation_mode": True,
        },
    )

    async def run_lifespan():
        async with api.lifespan(api.app):
            pass

    with pytest.raises(RuntimeError, match="No monitoring paths configured"):
        asyncio.run(run_lifespan())


def test_lifespan_rejects_multiple_watch_paths(monkeypatch):
    import asyncio

    monkeypatch.setattr(api, "init_db", lambda: None)
    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {
            "watch_paths": ["data/sandbox", "another/path"],
            "simulation_mode": True,
        },
    )

    async def run_lifespan():
        async with api.lifespan(api.app):
            pass

    with pytest.raises(RuntimeError, match="one watch path"):
        asyncio.run(run_lifespan())


def test_lifespan_rejects_disabled_simulation_mode(monkeypatch):
    import asyncio

    monkeypatch.setattr(api, "init_db", lambda: None)
    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {
            "watch_paths": ["data/sandbox"],
            "simulation_mode": False,
        },
    )

    async def run_lifespan():
        async with api.lifespan(api.app):
            pass

    with pytest.raises(RuntimeError, match="simulation_mode=true"):
        asyncio.run(run_lifespan())


def test_events_filters_search_and_pagination(monkeypatch, tmp_path):
    from datetime import datetime
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database.models import Base, FileEvent

    engine = create_engine(
        f"sqlite:///{(tmp_path / 'events_test.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestSession = sessionmaker(bind=engine)
    Base.metadata.create_all(bind=engine)

    db = TestSession()
    try:
        db.add_all([
            FileEvent(
                event_type="CREATE",
                file_path="data/sandbox/alpha.txt",
                old_path=None,
                new_path=None,
                file_size=100,
                entropy=2.0,
                timestamp="2026-12-01T10:00:00",
            ),
            FileEvent(
                event_type="MODIFY",
                file_path="data/sandbox/beta.txt",
                old_path=None,
                new_path=None,
                file_size=200,
                entropy=7.5,
                timestamp="2026-12-02T10:00:00",
            ),
            FileEvent(
                event_type="RENAME",
                file_path="data/sandbox/gamma.txt",
                old_path="data/sandbox/old.txt",
                new_path="data/sandbox/gamma.txt",
                file_size=300,
                entropy=3.0,
                timestamp="2026-12-03T10:00:00",
            ),
        ])
        db.commit()
    finally:
        db.close()

    monkeypatch.setattr(api, "SessionLocal", TestSession)

    try:
        # Specific event type, case-insensitive.
        response = client.get("/events", params={"event_type": "create"})
        assert response.status_code == 200
        assert len(response.json()["events"]) == 1
        assert response.json()["events"][0]["event_type"] == "CREATE"

        # ALL should not apply an event-type filter.
        response = client.get("/events", params={"event_type": "ALL"})
        assert response.status_code == 200
        assert response.json()["pagination"]["total_records"] == 3

        # Search should match a file path.
        response = client.get("/events", params={"search": "beta"})
        assert response.status_code == 200
        assert len(response.json()["events"]) == 1
        assert "beta" in response.json()["events"][0]["file_path"]

        # Date range should return the matching event.
        response = client.get(
            "/events",
            params={
                "start_date": "2026-12-02T00:00:00",
                "end_date": "2026-12-02T23:59:59",
            },
        )
        assert response.status_code == 200
        assert len(response.json()["events"]) == 1

        # Legacy limit parameter should control page size.
        response = client.get("/events", params={"limit": 2})
        assert response.status_code == 200
        assert response.json()["pagination"]["page_size"] == 2
        assert len(response.json()["events"]) == 2

        # Legacy limit is capped at 100.
        response = client.get("/events", params={"limit": 150})
        assert response.status_code == 200
        assert response.json()["pagination"]["page_size"] == 100

        # A page beyond the available range is clamped.
        response = client.get("/events", params={"page": 99, "page_size": 1})
        assert response.status_code == 200
        assert response.json()["pagination"]["page"] == 3
        assert len(response.json()["events"]) == 1

        # Empty results should still report at least one page.
        response = client.get(
            "/events",
            params={"event_type": "DELETE"},
        )
        assert response.status_code == 200
        assert response.json()["events"] == []
        assert response.json()["pagination"]["total_pages"] == 1

    finally:
        engine.dispose()


def test_alerts_filters_and_pagination(tmp_path, monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.database.models import Base, Alert

    database_path = tmp_path / "alerts_test.db"

    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )

    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    Base.metadata.create_all(bind=engine)

    try:
        db = TestSessionLocal()

        db.add_all([
            Alert(
                timestamp="2026-12-10T10:00:00",
                level="CRITICAL",
                score=90,
                message="Critical open alert",
                status="OPEN",
            ),
            Alert(
                timestamp="2026-12-11T10:00:00",
                level="WARNING",
                score=50,
                message="Warning open alert",
                status="OPEN",
            ),
            Alert(
                timestamp="2026-12-12T10:00:00",
                level="CRITICAL",
                score=85,
                message="Critical closed alert",
                status="CLOSED",
            ),
            Alert(
                timestamp="2026-12-13T10:00:00",
                level="CRITICAL",
                score=95,
                message="Another critical open alert",
                status="OPEN",
            ),
        ])

        db.commit()
        db.close()

        monkeypatch.setattr(api, "SessionLocal", TestSessionLocal)

        # All alerts and pagination
        response = client.get(
            "/alerts",
            params={"page": 1, "page_size": 2},
        )

        assert response.status_code == 200
        data = response.json()

        assert len(data["alerts"]) == 2
        assert data["pagination"]["total_records"] == 4
        assert data["pagination"]["total_pages"] == 2
        assert data["alerts"][0]["message"] == "Another critical open alert"
        assert "incident_id" in data["alerts"][0]

        # Level filter
        response = client.get(
            "/alerts",
            params={"level": "critical"},
        )

        assert response.status_code == 200
        assert len(response.json()["alerts"]) == 3

        # Status filter
        response = client.get(
            "/alerts",
            params={"status": "closed"},
        )

        assert response.status_code == 200
        assert len(response.json()["alerts"]) == 1
        assert response.json()["alerts"][0]["status"] == "CLOSED"

        # Start-date filter
        response = client.get(
            "/alerts",
            params={"start_date": "2026-12-11T00:00:00"},
        )

        assert response.status_code == 200
        assert len(response.json()["alerts"]) == 3

        # End-date filter
        response = client.get(
            "/alerts",
            params={"end_date": "2026-12-12T23:59:59"},
        )

        assert response.status_code == 200
        assert len(response.json()["alerts"]) == 3

        # Combined filters
        response = client.get(
            "/alerts",
            params={
                "level": "critical",
                "status": "open",
                "start_date": "2026-12-10T00:00:00",
                "end_date": "2026-12-12T23:59:59",
            },
        )

        assert response.status_code == 200
        results = response.json()["alerts"]

        assert len(results) == 1
        assert results[0]["message"] == "Critical open alert"

        # Second page
        response = client.get(
            "/alerts",
            params={"page": 2, "page_size": 2},
        )

        assert response.status_code == 200
        assert len(response.json()["alerts"]) == 2
        assert response.json()["pagination"]["page"] == 2

    finally:
        engine.dispose()


def test_dashboard_returns_404_when_file_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "BASE_DIR", tmp_path)

    response = client.get("/")

    assert response.status_code == 404
    assert response.json()["detail"] == "Dashboard file not found."


def test_reports_start_and_end_date_filters(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    old_report = tmp_path / "old.json"
    middle_report = tmp_path / "middle.json"
    new_report = tmp_path / "new.json"

    for report in (old_report, middle_report, new_report):
        report.write_text("{}", encoding="utf-8")

    old_time = datetime(2026, 12, 10, tzinfo=timezone.utc).timestamp()
    middle_time = datetime(2026, 12, 15, tzinfo=timezone.utc).timestamp()
    new_time = datetime(2026, 12, 20, tzinfo=timezone.utc).timestamp()

    import os

    os.utime(old_report, (old_time, old_time))
    os.utime(middle_report, (middle_time, middle_time))
    os.utime(new_report, (new_time, new_time))

    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {"reports_dir": str(tmp_path)},
    )

    # Start-date filter
    response = client.get(
        "/reports",
        params={"start_date": "2026-12-14T00:00:00"},
    )

    assert response.status_code == 200
    assert {item["name"] for item in response.json()["reports"]} == {
        "middle.json",
        "new.json",
    }

    # End-date filter
    response = client.get(
        "/reports",
        params={"end_date": "2026-12-16T00:00:00"},
    )

    assert response.status_code == 200
    assert {item["name"] for item in response.json()["reports"]} == {
        "old.json",
        "middle.json",
    }

def test_incidents_date_filters(tmp_path, monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.database.models import Base, Incident

    database_path = tmp_path / "incidents_test.db"

    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )

    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    Base.metadata.create_all(bind=engine)

    try:
        db = TestSessionLocal()

        db.add_all([
            Incident(
                timestamp="2026-12-10T10:00:00",
                level="CRITICAL",
                score=90,
                status="OPEN",
            ),
            Incident(
                timestamp="2026-12-15T10:00:00",
                level="WARNING",
                score=50,
                status="CLOSED",
            ),
            Incident(
                timestamp="2026-12-20T10:00:00",
                level="CRITICAL",
                score=95,
                status="OPEN",
            ),
        ])

        db.commit()
        db.close()

        monkeypatch.setattr(api, "SessionLocal", TestSessionLocal)

        # Start-date filter
        response = client.get(
            "/incidents",
            params={"start_date": "2026-12-14T00:00:00"},
        )

        assert response.status_code == 200
        assert len(response.json()["incidents"]) == 2

        # End-date filter
        response = client.get(
            "/incidents",
            params={"end_date": "2026-12-16T00:00:00"},
        )

        assert response.status_code == 200
        assert len(response.json()["incidents"]) == 2

        # Combined date filters
        response = client.get(
            "/incidents",
            params={
                "start_date": "2026-12-14T00:00:00",
                "end_date": "2026-12-16T00:00:00",
            },
        )

        assert response.status_code == 200
        incidents = response.json()["incidents"]

        assert len(incidents) == 1
        assert incidents[0]["level"] == "WARNING"

    finally:
        engine.dispose()


def test_settings_returns_500_when_config_save_fails(tmp_path, monkeypatch):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "simulation_mode: true\nanalysis_window_seconds: 60\nthresholds: {}\n",
        encoding="utf-8",
    )

    path_class = type(config_path)
    original_open = path_class.open

    def failing_open(self, mode="r", *args, **kwargs):
        if self == config_path and mode == "w":
            raise OSError("Permission denied")
        return original_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(api, "CONFIG_PATH", config_path)
    monkeypatch.setattr(path_class, "open", failing_open)

    response = client.post(
        "/settings",
        json={"analysis_window_seconds": 120},
    )

    assert response.status_code == 500
    assert "Could not save settings" in response.json()["detail"]
    assert "Permission denied" in response.json()["detail"]


def test_download_report_rejects_directory_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {"reports_dir": str(tmp_path)}
    )

    with pytest.raises(api.HTTPException) as error:
        api.download_report("../secret.json")

    assert error.value.status_code == 400
    assert error.value.detail == "Invalid filename."


def test_download_report_rejects_unsupported_extension(tmp_path, monkeypatch):
    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {"reports_dir": str(tmp_path)}
    )

    with pytest.raises(api.HTTPException) as error:
        api.download_report("report.txt")

    assert error.value.status_code == 400
    assert error.value.detail == "Only JSON and CSV reports are allowed."

def test_download_report_rejects_resolved_path_outside_directory(
    tmp_path, monkeypatch
):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()

    outside_path = tmp_path / "escape.json"

    monkeypatch.setattr(
        api,
        "load_config",
        lambda: {"reports_dir": str(reports_dir)}
    )

    original_resolve = Path.resolve

    def fake_resolve(path, *args, **kwargs):
        if path.name == "escape.json":
            return outside_path
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fake_resolve)

    with pytest.raises(api.HTTPException) as error:
        api.download_report("escape.json")

    assert error.value.status_code == 400
    assert error.value.detail == "Invalid report path."

def test_close_incident_returns_500_when_commit_fails():
    with tempfile.TemporaryDirectory(prefix="rdrs_api_error_test_") as temp:
        database_path = Path(temp) / "test_api_error.db"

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
            incident = Incident(
                level="CRITICAL",
                score=90,
                status="OPEN"
            )
            db.add(incident)
            db.commit()
            incident_id = incident.id
        finally:
            db.close()

        class FailingSession:
            def __init__(self):
                self.session = TestSessionLocal()
                self.rollback_called = False
                self.close_called = False

            def query(self, *args, **kwargs):
                return self.session.query(*args, **kwargs)

            def commit(self):
                raise RuntimeError("Simulated database commit failure")

            def rollback(self):
                self.rollback_called = True
                self.session.rollback()

            def refresh(self, *args, **kwargs):
                return self.session.refresh(*args, **kwargs)

            def close(self):
                self.close_called = True
                self.session.close()

        failing_session = FailingSession()

        try:
            with patch.object(
                api,
                "SessionLocal",
                return_value=failing_session
            ):
                response = client.patch(
                    f"/incidents/{incident_id}/close"
                )

            assert response.status_code == 500
            assert response.json()["detail"] == "Unable to close incident."
            assert failing_session.rollback_called is True
            assert failing_session.close_called is True
        finally:
            engine.dispose()

