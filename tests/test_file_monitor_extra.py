from pathlib import Path

import app.detectors.file_monitor as fm
from pathlib import Path

def test_quarantine_copies_file_and_preserves_original(tmp_path, monkeypatch):
    source = tmp_path / "evidence.txt"
    quarantine = tmp_path / "quarantine"
    original_content = "Safe test evidence"

    source.write_text(original_content, encoding="utf-8")

    monkeypatch.setattr(fm, "SIMULATION_MODE", True)
    monkeypatch.setattr(fm, "QUARANTINE_DIR", quarantine)

    result = fm.quarantine_file(source)

    assert result is not None
    destination = Path(result)
    assert destination.exists()
    assert destination.read_text(encoding="utf-8") == original_content
    assert source.exists()
    assert source.read_text(encoding="utf-8") == original_content
    assert destination != source


def test_quarantine_blocked_when_simulation_disabled(tmp_path, monkeypatch):
    source = tmp_path / "evidence.txt"
    source.write_text("Safe evidence", encoding="utf-8")

    monkeypatch.setattr(fm, "SIMULATION_MODE", False)
    monkeypatch.setattr(fm, "QUARANTINE_DIR", tmp_path / "quarantine")

    assert fm.quarantine_file(source) is None
    assert source.exists()


def test_quarantine_missing_file_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(fm, "SIMULATION_MODE", True)
    monkeypatch.setattr(fm, "QUARANTINE_DIR", tmp_path / "quarantine")

    assert fm.quarantine_file(tmp_path / "missing.txt") is None


def test_quarantine_copy_failure_returns_none(tmp_path, monkeypatch):
    source = tmp_path / "evidence.txt"
    source.write_text("Safe evidence", encoding="utf-8")

    monkeypatch.setattr(fm, "SIMULATION_MODE", True)
    monkeypatch.setattr(fm, "QUARANTINE_DIR", tmp_path / "quarantine")

    def fail_copy(*args, **kwargs):
        raise OSError("Simulated copy failure")

    monkeypatch.setattr(fm.shutil, "copy2", fail_copy)

    assert fm.quarantine_file(source) is None
    assert source.exists()

from types import SimpleNamespace


def test_process_event_ignores_excluded_paths(monkeypatch):
    calls = []

    monkeypatch.setattr(fm, "is_ignored_path", lambda path: True)
    monkeypatch.setattr(fm, "save_event", lambda *args: calls.append("saved"))

    event = SimpleNamespace(
        src_path="ignored.txt",
        dest_path="ignored.txt",
        is_directory=False,
    )

    fm.FileMonitor().process_event("CREATE", event)

    assert calls == []


def test_process_event_ignores_rename_into_excluded_path(monkeypatch):
    calls = []

    monkeypatch.setattr(
        fm,
        "is_ignored_path",
        lambda path: path == "ignored.txt",
    )
    monkeypatch.setattr(
        fm,
        "save_event",
        lambda *args: calls.append("saved"),
    )

    event = SimpleNamespace(
        src_path="normal.txt",
        dest_path="ignored.txt",
        is_directory=False,
    )

    fm.FileMonitor().on_moved(event)

    assert calls == []


def test_process_event_does_not_analyze_when_save_fails(monkeypatch):
    calls = []

    monkeypatch.setattr(fm, "is_ignored_path", lambda path: False)
    monkeypatch.setattr(fm, "save_event", lambda *args: None)
    monkeypatch.setattr(fm, "analyze_threat", lambda: calls.append("analyzed"))

    event = SimpleNamespace(
        src_path="sample.txt",
        is_directory=False,
    )

    fm.FileMonitor().on_modified(event)

    assert calls == []


def test_process_event_delete_analyzes_successfully(monkeypatch):
    calls = []

    monkeypatch.setattr(fm, "is_ignored_path", lambda path: False)
    monkeypatch.setattr(fm, "save_event", lambda *args: 1)
    monkeypatch.setattr(fm, "analyze_threat", lambda: calls.append("analyzed"))

    event = SimpleNamespace(
        src_path="sample.txt",
        is_directory=False,
    )

    fm.FileMonitor().on_deleted(event)

    assert calls == ["analyzed"]


def test_get_cached_process_metrics_returns_copy(monkeypatch):
    original = {"cpu_spike": 45.0, "unknown_process": 2}

    monkeypatch.setattr(fm, "_process_metrics", original)

    result = fm.get_cached_process_metrics()
    result["cpu_spike"] = 99.0

    assert original["cpu_spike"] == 45.0

import pytest


def test_start_monitor_rejects_missing_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        fm.start_monitor(tmp_path / "missing")


def test_start_monitor_rejects_file_path(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("Safe test", encoding="utf-8")

    with pytest.raises(NotADirectoryError):
        fm.start_monitor(file_path)


def test_start_monitor_rejects_internal_directory(tmp_path, monkeypatch):
    internal_dir = tmp_path / "internal"
    internal_dir.mkdir()

    monkeypatch.setattr(fm, "is_ignored_path", lambda path: True)

    with pytest.raises(ValueError):
        fm.start_monitor(internal_dir)
from types import SimpleNamespace


def test_start_monitor_success(tmp_path, monkeypatch):

    class FakeObserver:
        def __init__(self):
            self.started = False

        def schedule(self, *args, **kwargs):
            pass

        def start(self):
            self.started = True

        def is_alive(self):
            return self.started

    class FakeThread:
        def __init__(self, **kwargs):
            self.started = False

        def start(self):
            self.started = True

        def is_alive(self):
            return self.started

    observer = FakeObserver()

    monkeypatch.setattr(fm, "Observer", lambda: observer)
    monkeypatch.setattr(fm.threading, "Thread", FakeThread)
    monkeypatch.setattr(fm, "write_monitor_heartbeat", lambda: None)

    fm.start_monitor(tmp_path)

    assert observer.started is True
    assert fm._process_thread.started is True
    assert fm._analysis_thread.started is True
    
    fm._observer = None
    fm._process_thread = None
    fm._analysis_thread = None
    fm._process_stop.set()


def test_stop_monitor_clears_stopped_components(monkeypatch):
    class FakeComponent:
        def is_alive(self):
            return False

    monkeypatch.setattr(fm, "_observer", FakeComponent())
    monkeypatch.setattr(fm, "_process_thread", FakeComponent())
    monkeypatch.setattr(fm, "MONITOR_STATUS_FILE", Path("unused_status.json"))
    monkeypatch.setattr(fm, "_analysis_thread", None)
    
    removed = []
    monkeypatch.setattr(
        Path,
        "unlink",
        lambda self, missing_ok=False: removed.append(str(self)),
    )

    fm.stop_monitor()

    assert fm._observer is None
    assert fm._process_thread is None
    assert removed == ["unused_status.json"]
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, Incident, Alert


@pytest.fixture
def isolated_incident_db(tmp_path, monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)

    TestSession = sessionmaker(bind=engine)

    reports = tmp_path / "reports"
    reports.mkdir()

    monkeypatch.setattr(fm, "SessionLocal", TestSession)
    monkeypatch.setattr(fm, "SIMULATION_MODE", True)
    monkeypatch.setattr(fm, "REPORTS_DIR", reports)

    yield TestSession

    engine.dispose()


def test_create_critical_incident_saves_incident_and_alert(
    isolated_incident_db, tmp_path, monkeypatch
):
    TestSession = isolated_incident_db
    evidence = tmp_path / "evidence.txt"
    evidence.write_text("Safe test evidence", encoding="utf-8")

    quarantined = tmp_path / "quarantine" / "evidence.txt"
    quarantined.parent.mkdir()
    quarantined.write_text("Safe test evidence", encoding="utf-8")

    monkeypatch.setattr(fm, "critical_incident_exists", lambda: False)
    monkeypatch.setattr(fm, "get_recent_evidence", lambda: [str(evidence)])
    monkeypatch.setattr(fm, "quarantine_file", lambda path: str(quarantined))

    details = {
        "timestamp": "2026-12-16T10:00:00",
        "incident_id": "test-incident-001",
        "level": "CRITICAL",
        "score": 95,
        "modifications": 10,
        "renames": 5,
        "description": "Test incident",
        "evidence_files": [str(quarantined)],
        "status": "OPEN",
    }

    monkeypatch.setattr(fm, "create_incident", lambda **kwargs: details.copy())
    monkeypatch.setattr(fm, "generate_json_report", lambda data: "test.json")
    monkeypatch.setattr(fm, "generate_csv_report", lambda data: "test.csv")

    result = fm.create_critical_incident(
        score=95,
        level="CRITICAL",
        modifications=10,
        renames=5,
        entropy_value=7.5,
        process_metrics={
            "cpu_spike": 90.0,
            "unknown_process": 3,
        },
    )

    assert result is not None
    assert result["entropy"] == 7.5
    assert evidence.exists()
    assert quarantined.exists()

    db = TestSession()
    incident = db.query(Incident).one()
    alert = db.query(Alert).one()

    assert incident.level == "CRITICAL"
    assert incident.score == 95
    assert alert.incident_id == incident.id
    assert alert.status == "OPEN"

    db.close()


def test_create_critical_incident_stops_without_evidence(
    isolated_incident_db, monkeypatch
):
    monkeypatch.setattr(fm, "critical_incident_exists", lambda: False)
    monkeypatch.setattr(fm, "get_recent_evidence", lambda: [])
    monkeypatch.setattr(fm, "SIMULATION_MODE", True)

    result = fm.create_critical_incident(
        score=95,
        level="CRITICAL",
        modifications=10,
        renames=5,
        entropy_value=7.5,
        process_metrics={
            "cpu_spike": 90.0,
            "unknown_process": 3,
        },
    )

    assert result is None

    db = isolated_incident_db()
    assert db.query(Incident).count() == 0
    assert db.query(Alert).count() == 0
    db.close()


def test_create_critical_incident_stops_when_duplicate_exists(
    isolated_incident_db, monkeypatch
):
    monkeypatch.setattr(fm, "critical_incident_exists", lambda: True)

    def unexpected_call():
        pytest.fail("Evidence collection should not run for duplicate incidents")

    monkeypatch.setattr(fm, "get_recent_evidence", unexpected_call)

    result = fm.create_critical_incident(
        95, "CRITICAL", 10, 5, 7.5,
        {"cpu_spike": 90.0, "unknown_process": 3},
    )

    assert result is None


def test_create_critical_incident_blocked_when_simulation_disabled(
    isolated_incident_db, monkeypatch
):
    monkeypatch.setattr(fm, "critical_incident_exists", lambda: False)
    monkeypatch.setattr(fm, "SIMULATION_MODE", False)

    def unexpected_call():
        pytest.fail("Evidence collection must be blocked")

    monkeypatch.setattr(fm, "get_recent_evidence", unexpected_call)

    result = fm.create_critical_incident(
        95, "CRITICAL", 10, 5, 7.5,
        {"cpu_spike": 90.0, "unknown_process": 3},
    )

    assert result is None


def test_create_critical_incident_handles_details_creation_failure(
    isolated_incident_db, tmp_path, monkeypatch
):
    evidence = tmp_path / "evidence.txt"
    evidence.write_text("Safe test evidence", encoding="utf-8")

    quarantined = tmp_path / "quarantined.txt"
    quarantined.write_text("Safe test evidence", encoding="utf-8")

    monkeypatch.setattr(fm, "critical_incident_exists", lambda: False)
    monkeypatch.setattr(fm, "get_recent_evidence", lambda: [str(evidence)])
    monkeypatch.setattr(fm, "quarantine_file", lambda path: str(quarantined))

    def fail_creation(**kwargs):
        raise RuntimeError("Simulated incident creation failure")

    monkeypatch.setattr(fm, "create_incident", fail_creation)

    result = fm.create_critical_incident(
        95, "CRITICAL", 10, 5, 7.5,
        {"cpu_spike": 90.0, "unknown_process": 3},
    )

    assert result is None
    assert evidence.exists()
    assert quarantined.exists()

    db = isolated_incident_db()
    assert db.query(Incident).count() == 0
    assert db.query(Alert).count() == 0
    db.close()


def test_create_critical_incident_rolls_back_database_failure(
    isolated_incident_db, tmp_path, monkeypatch
):
    from sqlalchemy import event

    TestSession = isolated_incident_db

    evidence = tmp_path / "evidence.txt"
    evidence.write_text("Safe test evidence", encoding="utf-8")

    quarantined = tmp_path / "quarantined.txt"
    quarantined.write_text("Safe test evidence", encoding="utf-8")

    monkeypatch.setattr(fm, "critical_incident_exists", lambda: False)
    monkeypatch.setattr(fm, "get_recent_evidence", lambda: [str(evidence)])
    monkeypatch.setattr(fm, "quarantine_file", lambda path: str(quarantined))

    details = {
        "timestamp": "2026-12-16T10:00:00",
        "incident_id": "rollback-test",
        "level": "CRITICAL",
        "score": 95,
        "modifications": 10,
        "renames": 5,
        "description": "Rollback test",
        "evidence_files": [str(quarantined)],
        "status": "OPEN",
    }

    monkeypatch.setattr(fm, "create_incident", lambda **kwargs: details.copy())

    def fail_commit(session):
        raise RuntimeError("Simulated database commit failure")

    event.listen(TestSession.class_, "before_commit", fail_commit)

    try:
        result = fm.create_critical_incident(
            95, "CRITICAL", 10, 5, 7.5,
            {"cpu_spike": 90.0, "unknown_process": 3},
        )
    finally:
        event.remove(TestSession.class_, "before_commit", fail_commit)

    assert result is None

    db = TestSession()
    assert db.query(Incident).count() == 0
    assert db.query(Alert).count() == 0
    db.close()

    assert evidence.exists()
    assert quarantined.exists()


def test_create_critical_incident_survives_report_generation_failure(
    isolated_incident_db, tmp_path, monkeypatch
):
    TestSession = isolated_incident_db

    evidence = tmp_path / "evidence.txt"
    evidence.write_text("Safe evidence", encoding="utf-8")

    quarantined = tmp_path / "quarantined.txt"
    quarantined.write_text("Safe evidence", encoding="utf-8")

    monkeypatch.setattr(fm, "critical_incident_exists", lambda: False)
    monkeypatch.setattr(fm, "get_recent_evidence", lambda: [str(evidence)])
    monkeypatch.setattr(fm, "quarantine_file", lambda path: str(quarantined))

    details = {
        "timestamp": "2026-12-16T10:00:00",
        "incident_id": "report-failure-test",
        "level": "CRITICAL",
        "score": 95,
        "modifications": 10,
        "renames": 5,
        "description": "Report failure test",
        "evidence_files": [str(quarantined)],
        "status": "OPEN",
    }

    monkeypatch.setattr(fm, "create_incident", lambda **kwargs: details.copy())

    def fail_report(data):
        raise OSError("Simulated report failure")

    monkeypatch.setattr(fm, "generate_json_report", fail_report)

    result = fm.create_critical_incident(
        95, "CRITICAL", 10, 5, 7.5,
        {"cpu_spike": 90.0, "unknown_process": 3},
    )

    assert result is not None

    db = TestSession()
    assert db.query(Incident).count() == 1
    assert db.query(Alert).count() == 1
    db.close()

    assert evidence.exists()
    assert quarantined.exists()

def test_create_standalone_critical_alert_saves_alert(
    isolated_incident_db
):
    TestSession = isolated_incident_db

    alert_id = fm.create_standalone_critical_alert(
        score=70,
        entropy_value=3.97,
        process_metrics={
            "cpu_spike": 0.0,
            "unknown_process": 0,
        },
    )

    db = TestSession()
    alert = db.query(Alert).filter(Alert.id == alert_id).one()

    assert alert.level == "CRITICAL"
    assert alert.score == 70
    assert alert.status == "OPEN"
    assert alert.incident_id is None
    assert db.query(Incident).count() == 0

    db.close()


def test_create_standalone_critical_alert_prevents_duplicates(
    isolated_incident_db
):
    TestSession = isolated_incident_db

    first_id = fm.create_standalone_critical_alert(
        score=70,
        entropy_value=3.97,
        process_metrics={
            "cpu_spike": 0.0,
            "unknown_process": 0,
        },
    )

    second_id = fm.create_standalone_critical_alert(
        score=75,
        entropy_value=4.0,
        process_metrics={
            "cpu_spike": 0.0,
            "unknown_process": 0,
        },
    )

    db = TestSession()

    assert first_id == second_id
    assert db.query(Alert).count() == 1
    assert db.query(Incident).count() == 0

    db.close()

