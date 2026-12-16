
import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.detectors.file_monitor as fm
from app.database.models import (
    Base,
    FileEvent,
    ThreatScore,
    Incident,
)


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(engine)

    TestSession = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    monkeypatch.setattr(fm, "SessionLocal", TestSession)

    sandbox = tmp_path / "sandbox"
    quarantine = tmp_path / "quarantine"
    reports = tmp_path / "reports"
    logs = tmp_path / "logs"

    sandbox.mkdir()
    quarantine.mkdir()
    reports.mkdir()
    logs.mkdir()

    monkeypatch.setattr(fm, "WATCH_PATHS", [sandbox])
    monkeypatch.setattr(fm, "QUARANTINE_DIR", quarantine)
    monkeypatch.setattr(fm, "REPORTS_DIR", reports)
    monkeypatch.setattr(fm, "MONITOR_STATUS_FILE", logs / "monitor_status.json")
    monkeypatch.setattr(
        fm,
        "DATABASE_PATH",
        tmp_path / "rdrs.db",
    )
    monkeypatch.setattr(
        fm,
        "config",
        {**fm.config, "logs_dir": str(logs)},
    )
    monkeypatch.setattr(fm, "ANALYSIS_WINDOW", 3600)

    yield TestSession, sandbox

    engine.dispose()


def test_is_ignored_path(test_db):
    _, sandbox = test_db

    assert fm.is_ignored_path(sandbox / "sample.txt") is False
    assert fm.is_ignored_path(fm.QUARANTINE_DIR / "sample.txt") is True
    assert fm.is_ignored_path(fm.REPORTS_DIR / "report.json") is True
    assert fm.is_ignored_path(fm.MONITOR_STATUS_FILE) is True
    assert fm.is_ignored_path(fm.DATABASE_PATH) is True
    assert fm.is_ignored_path(
        Path(str(fm.DATABASE_PATH) + "-wal")
    ) is True


def test_save_create_event(test_db, monkeypatch):
    TestSession, sandbox = test_db

    source = sandbox / "created.txt"
    source.write_text("Safe test content", encoding="utf-8")

    monkeypatch.setattr(fm, "file_entropy", lambda path: 3.5)

    event = SimpleNamespace(src_path=str(source))

    event_id = fm.save_event("CREATE", event)

    db = TestSession()
    saved = db.query(FileEvent).one()

    assert event_id == saved.id
    assert saved.event_type == "CREATE"
    assert saved.file_path == str(source)
    assert saved.file_extension == ".txt"
    assert saved.file_size == len(b"Safe test content")
    assert saved.entropy == 3.5

    db.close()


def test_save_rename_event(test_db, monkeypatch):
    TestSession, sandbox = test_db

    source = sandbox / "old.txt"
    destination = sandbox / "new.txt"
    destination.write_text("Renamed content", encoding="utf-8")

    monkeypatch.setattr(fm, "file_entropy", lambda path: 2.5)

    event = SimpleNamespace(
        src_path=str(source),
        dest_path=str(destination),
    )

    event_id = fm.save_event("RENAME", event)

    db = TestSession()
    saved = db.query(FileEvent).one()

    assert event_id == saved.id
    assert saved.event_type == "RENAME"
    assert saved.old_path == str(source)
    assert saved.new_path == str(destination)
    assert saved.file_path == str(destination)

    db.close()



def test_save_event_database_failure(test_db, monkeypatch):
    class BrokenSession:
        def add(self, record):
            pass

        def commit(self):
            raise RuntimeError("Database unavailable")

        def rollback(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(
        fm,
        "SessionLocal",
        lambda: BrokenSession(),
    )

    event = SimpleNamespace(src_path="sample.txt")

    assert fm.save_event("CREATE", event) is None



def test_get_recent_evidence(test_db):
    TestSession, sandbox = test_db

    evidence_file = sandbox / "evidence.txt"
    evidence_file.write_text("Safe evidence", encoding="utf-8")

    db = TestSession()
    db.add(
        FileEvent(
            event_type="MODIFY",
            file_path=str(evidence_file),
            timestamp=datetime.now().isoformat(),
        )
    )
    db.commit()
    db.close()

    evidence = fm.get_recent_evidence()

    assert str(evidence_file.resolve()) in evidence


def test_get_recent_evidence_excludes_outside_files(test_db):
    TestSession, sandbox = test_db

    outside = sandbox.parent / "outside.txt"
    outside.write_text("Outside monitored folder", encoding="utf-8")

    db = TestSession()
    db.add(
        FileEvent(
            event_type="CREATE",
            file_path=str(outside),
            timestamp=datetime.now().isoformat(),
        )
    )
    db.commit()
    db.close()

    assert str(outside.resolve()) not in fm.get_recent_evidence()


def test_get_recent_evidence_excludes_deleted_files(test_db):
    TestSession, sandbox = test_db

    missing_file = sandbox / "deleted.txt"

    db = TestSession()
    db.add(
        FileEvent(
            event_type="MODIFY",
            file_path=str(missing_file),
            timestamp=datetime.now().isoformat(),
        )
    )
    db.commit()
    db.close()

    assert fm.get_recent_evidence() == []


def test_save_threat_score(test_db):
    TestSession, _ = test_db

    score_id = fm.save_threat_score(
        score=75,
        level="CRITICAL",
        modifications=5,
        renames=3,
        entropy_value=7.5,
        process_metrics={
            "cpu_spike": 85.0,
            "unknown_process": 2,
        },
    )

    db = TestSession()
    saved = db.query(ThreatScore).one()

    assert score_id == saved.id
    assert saved.score == 75
    assert saved.level == "CRITICAL"
    assert saved.modifications == 5
    assert saved.renames == 3

    signals = json.loads(saved.signals)
    assert signals["cpu_spike"] == 85.0
    assert signals["unknown_process"] == 2

    db.close()


def test_critical_incident_exists(test_db):
    TestSession, _ = test_db

    assert fm.critical_incident_exists() is False

    db = TestSession()
    db.add(
        Incident(
            level="CRITICAL",
            score=90,
            status="OPEN",
        )
    )
    db.commit()
    db.close()

    assert fm.critical_incident_exists() is True


def test_file_monitor_created_event(test_db, monkeypatch):
    calls = []

    monkeypatch.setattr(fm, "is_ignored_path", lambda path: False)
    monkeypatch.setattr(fm, "save_event", lambda mode, event: 1)
    monkeypatch.setattr(fm, "analyze_threat", lambda: calls.append("analyzed"))

    event = SimpleNamespace(
        src_path="sample.txt",
        is_directory=False,
    )

    fm.FileMonitor().on_created(event)

    assert calls == ["analyzed"]


def test_file_monitor_ignores_directories(test_db, monkeypatch):
    calls = []

    monkeypatch.setattr(fm, "save_event", lambda mode, event: calls.append(mode))

    event = SimpleNamespace(
        src_path="folder",
        is_directory=True,
    )

    fm.FileMonitor().on_created(event)

    assert calls == []


def test_analyze_threat_normal_level(test_db, monkeypatch):
    monkeypatch.setattr(fm, "get_event_counts", lambda: (0, 0))
    monkeypatch.setattr(fm, "get_average_file_entropy", lambda: 2.0)
    monkeypatch.setattr(
        fm,
        "get_cached_process_metrics",
        lambda: {"cpu_spike": 10.0, "unknown_process": 0},
    )
    monkeypatch.setattr(fm, "calculate_threat_score", lambda **kwargs: 0)
    monkeypatch.setattr(fm, "threat_level", lambda score: "NORMAL")

    saved = []
    incidents = []

    monkeypatch.setattr(
        fm,
        "save_threat_score",
        lambda *args: saved.append(args),
    )
    monkeypatch.setattr(
        fm,
        "create_critical_incident",
        lambda *args: incidents.append(args),
    )

    result = fm.analyze_threat()

    assert result["score"] == 0
    assert result["level"] == "NORMAL"
    assert result["modifications"] == 0
    assert len(saved) == 1
    assert incidents == []


def test_get_monitor_status_missing_heartbeat(test_db):
    assert fm.get_monitor_status() == {
        "file_monitor_running": False,
        "process_monitor_running": False,
    }


def test_write_and_read_monitor_heartbeat(test_db, monkeypatch):
    class FakeWorker:
        def is_alive(self):
            return True

    monkeypatch.setattr(fm, "_observer", FakeWorker())
    monkeypatch.setattr(fm, "_process_thread", FakeWorker())
    monkeypatch.setattr(fm, "_process_monitor_healthy", True)

    fm.write_monitor_heartbeat()

    assert fm.MONITOR_STATUS_FILE.exists()

    status = json.loads(
        fm.MONITOR_STATUS_FILE.read_text(encoding="utf-8")
    )

    assert status["file_monitor_running"] is True
    assert status["process_monitor_running"] is True

    assert fm.get_monitor_status() == {
        "file_monitor_running": True,
        "process_monitor_running": True,
    }
