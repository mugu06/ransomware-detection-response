
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models import Base, Process, SystemMetric
import app.detectors.process_monitor as monitor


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

    monkeypatch.setattr(monitor, "SessionLocal", TestSession)

    yield TestSession

    test_engine.dispose()


def test_save_system_metric(test_db):
    assert monitor.save_system_metric(75.5) is True

    db = test_db()
    metric = db.query(SystemMetric).one()

    assert metric.cpu_percent == 75.5

    db.close()


def test_save_process_snapshot(test_db):
    processes = [
        {
            "pid": 1234,
            "name": "test_process.exe",
            "executable_path": "C:\\test\\test_process.exe",
            "parent_pid": 100,
            "parent_name": "explorer.exe",
            "cpu_percent": 12.5,
            "memory_percent": 2.5,
            "memory_rss": 102400,
            "disk_write_bytes": 2048
        }
    ]

    saved_count = monitor.save_process_snapshot(processes)

    assert saved_count == 1

    db = test_db()
    saved = db.query(Process).one()

    assert saved.pid == 1234
    assert saved.name == "test_process.exe"
    assert saved.cpu_percent == 12.5

    db.close()


def test_save_empty_process_snapshot(test_db):
    assert monitor.save_process_snapshot([]) == 0

    db = test_db()
    assert db.query(Process).count() == 0
    db.close()


def test_calculate_process_metrics(test_db, monkeypatch):
    monkeypatch.setattr(
        monitor.psutil,
        "cpu_percent",
        lambda interval=None: 85.0
    )
    monkeypatch.setattr(
        monitor,
        "TRUSTED_PROCESSES",
        {"python.exe", "explorer.exe"}
    )

    processes = [
        {"name": "python.exe"},
        {"name": "explorer.exe"},
        {"name": "unknown.exe"}
    ]

    result = monitor.calculate_process_metrics(processes)

    assert result == {
        "cpu_spike": 85.0,
        "unknown_process": 1
    }

    db = test_db()
    metric = db.query(SystemMetric).one()

    assert metric.cpu_percent == 85.0

    db.close()


def test_calculate_process_metrics_without_trusted_processes(
    test_db, monkeypatch
):
    monkeypatch.setattr(
        monitor.psutil,
        "cpu_percent",
        lambda interval=None: 20.0
    )
    monkeypatch.setattr(monitor, "TRUSTED_PROCESSES", set())

    result = monitor.calculate_process_metrics([
        {"name": "unknown.exe"},
    ])

    assert result == {
        "cpu_spike": 20.0,
        "unknown_process": 0
    }


def test_monitor_processes_combines_snapshot_and_metrics(
    test_db, monkeypatch
):
    processes = [
        {
            "pid": 4321,
            "name": "sample.exe",
            "executable_path": "C:\\sample.exe",
            "parent_pid": 100,
            "parent_name": "explorer.exe",
            "cpu_percent": 5.0,
            "memory_percent": 1.0,
            "memory_rss": 2048,
            "disk_write_bytes": 512
        }
    ]

    monkeypatch.setattr(
        monitor,
        "get_processes",
        lambda: processes
    )
    monkeypatch.setattr(
        monitor,
        "calculate_process_metrics",
        lambda items: {
            "cpu_spike": 30.0,
            "unknown_process": 1
        }
    )

    result = monitor.monitor_processes()

    assert result == {
        "cpu_spike": 30.0,
        "unknown_process": 1
    }

    db = test_db()
    assert db.query(Process).count() == 1
    db.close()
