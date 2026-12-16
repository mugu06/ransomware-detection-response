import app.detectors.file_monitor as fm


def test_critical_incident_exists_returns_true_on_database_error(monkeypatch):
    class FakeDB:
        closed = False

        def query(self, model):
            raise RuntimeError("Database unavailable")

        def close(self):
            self.closed = True

    db = FakeDB()
    monkeypatch.setattr(fm, "SessionLocal", lambda: db)

    assert fm.critical_incident_exists() is True
    assert db.closed is True


def test_process_monitor_loop_updates_metrics_and_heartbeat(monkeypatch):
    calls = {"heartbeat": 0}

    monkeypatch.setattr(fm, "_process_stop", type(
        "Stop", (), {
            "is_set": lambda self: calls["heartbeat"] > 0,
            "wait": lambda self, interval: None,
        }
    )())

    monkeypatch.setattr(
        fm, "monitor_processes",
        lambda: {"cpu_spike": 12.0, "unknown_process": 1},
    )

    monkeypatch.setattr(
        fm, "write_monitor_heartbeat",
        lambda: calls.update(heartbeat=calls["heartbeat"] + 1),
    )

    fm.process_monitor_loop(interval=0)

    assert fm.get_cached_process_metrics() == {
        "cpu_spike": 12.0,
        "unknown_process": 1,
    }
    assert fm._process_monitor_healthy is True
    assert calls["heartbeat"] == 1


def test_process_monitor_loop_handles_collection_failure(monkeypatch):
    calls = {"heartbeat": 0}

    monkeypatch.setattr(fm, "_process_stop", type(
        "Stop", (), {
            "is_set": lambda self: calls["heartbeat"] > 0,
            "wait": lambda self, interval: None,
        }
    )())

    def fail_collection():
        raise RuntimeError("Process collection failed")

    monkeypatch.setattr(fm, "monitor_processes", fail_collection)

    monkeypatch.setattr(
        fm, "write_monitor_heartbeat",
        lambda: calls.update(heartbeat=calls["heartbeat"] + 1),
    )

    fm.process_monitor_loop(interval=0)

    assert fm._process_monitor_healthy is False
    assert calls["heartbeat"] == 1
