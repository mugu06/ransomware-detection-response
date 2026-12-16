
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, FileEvent, Process, SystemMetric
import app.detectors.threat_analyzer as analyzer


@pytest.fixture
def test_db(monkeypatch):
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(test_engine)

    TestSession = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False
    )

    monkeypatch.setattr(analyzer, "engine", test_engine)
    monkeypatch.setattr(analyzer, "SessionLocal", TestSession)
    monkeypatch.setattr(
        analyzer,
        "get_window_start",
        lambda: (datetime.now() - timedelta(minutes=5)).isoformat()
    )

    yield TestSession

    test_engine.dispose()


def add_event(db, event_type, path, entropy=0.0,
              old_path=None, new_path=None, timestamp=None):
    event = FileEvent(
        event_type=event_type,
        file_path=path,
        entropy=entropy,
        old_path=old_path,
        new_path=new_path,
        timestamp=timestamp or datetime.now().isoformat()
    )
    db.add(event)
    db.commit()
    return event


def test_empty_database_returns_zero_metrics(test_db):
    assert analyzer.get_average_file_entropy() == 0.0
    assert analyzer.latest_file_entropy() == 0.0
    assert analyzer.get_event_counts() == (0, 0)


def test_average_entropy_uses_latest_active_file_events(test_db):
    db = test_db()

    add_event(db, "MODIFY", "a.txt", 6.0)
    add_event(db, "MODIFY", "a.txt", 8.0)
    add_event(db, "MODIFY", "b.txt", 4.0)

    db.close()

    assert analyzer.get_average_file_entropy() == 6.0


def test_delete_invalidates_previous_entropy(test_db):
    db = test_db()

    add_event(db, "MODIFY", "a.txt", 7.5)
    add_event(db, "DELETE", "a.txt")

    db.close()

    assert analyzer.get_average_file_entropy() == 0.0
    assert analyzer.latest_file_entropy() == 0.0


def test_rename_removes_old_path_and_tracks_new_path(test_db):
    db = test_db()

    add_event(db, "MODIFY", "old.txt", 7.0)
    add_event(
        db,
        "RENAME",
        "new.txt",
        5.0,
        old_path="old.txt",
        new_path="new.txt"
    )

    db.close()

    assert analyzer.get_average_file_entropy() == 5.0
    assert analyzer.latest_file_entropy() == 5.0


def test_event_counts_use_distinct_paths(test_db):
    db = test_db()

    add_event(db, "MODIFY", "a.txt")
    add_event(db, "MODIFY", "a.txt")
    add_event(db, "MODIFY", "b.txt")
    add_event(
        db, "RENAME", "c.txt",
        old_path="old1.txt", new_path="c.txt"
    )
    add_event(
        db, "RENAME", "d.txt",
        old_path="old2.txt", new_path="d.txt"
    )

    db.close()

    assert analyzer.get_event_counts() == (2, 2)


def test_old_events_are_excluded_from_analysis_window(test_db):
    db = test_db()

    old_timestamp = (
        datetime.now() - timedelta(minutes=10)
    ).isoformat()

    add_event(
        db, "MODIFY", "old.txt", 8.0,
        timestamp=old_timestamp
    )

    db.close()

    assert analyzer.get_event_counts() == (0, 0)
    assert analyzer.get_average_file_entropy() == 0.0


def test_latest_entropy_returns_latest_active_event(test_db):
    db = test_db()

    add_event(db, "MODIFY", "a.txt", 5.0)
    add_event(db, "MODIFY", "b.txt", 7.8)

    db.close()

    assert analyzer.latest_file_entropy() == 7.8


def test_process_metrics_uses_latest_cpu_and_trusted_names(
    test_db, monkeypatch
):
    db = test_db()

    db.add(SystemMetric(cpu_percent=25.0))
    db.add(SystemMetric(cpu_percent=82.5))

    db.add(Process(pid=100, name="python"))
    db.add(Process(pid=100, name="python"))
    db.add(Process(pid=200, name="unknown.exe"))
    db.add(Process(pid=300, name=None))

    db.commit()
    db.close()

    monkeypatch.setattr(
        analyzer,
        "get_trusted_processes",
        lambda: {"python"}
    )

    assert analyzer.get_process_metrics() == {
        "cpu_spike": 82.5,
        "unknown_process": 2
    }


def test_process_metrics_without_trusted_list(test_db, monkeypatch):
    db = test_db()

    db.add(SystemMetric(cpu_percent=45.0))
    db.add(Process(pid=100, name="unknown.exe"))
    db.commit()
    db.close()

    monkeypatch.setattr(
        analyzer,
        "get_trusted_processes",
        lambda: set()
    )

    assert analyzer.get_process_metrics() == {
        "cpu_spike": 45.0,
        "unknown_process": 0
    }


def test_detection_metrics_combines_all_signals(
    test_db, monkeypatch
):
    monkeypatch.setattr(
        analyzer, "get_event_counts", lambda: (3, 2)
    )
    monkeypatch.setattr(
        analyzer, "get_average_file_entropy", lambda: 7.2
    )
    monkeypatch.setattr(
        analyzer,
        "get_process_metrics",
        lambda: {
            "cpu_spike": 85.0,
            "unknown_process": 2
        }
    )

    assert analyzer.get_detection_metrics() == {
        "modifications": 3,
        "renames": 2,
        "entropy": 7.2,
        "cpu_spike": 85.0,
        "unknown_process": 2
    }
