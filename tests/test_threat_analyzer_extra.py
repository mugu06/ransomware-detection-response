import app.detectors.threat_analyzer as analyzer


class BrokenConnectionEngine:
    def connect(self):
        raise RuntimeError("Simulated database connection failure")


class BrokenSession:
    def query(self, *args, **kwargs):
        raise RuntimeError("Simulated database query failure")

    def close(self):
        self.closed = True


def test_average_entropy_database_failure(monkeypatch):
    monkeypatch.setattr(
        analyzer, "get_window_start", lambda: "2026-12-16T00:00:00"
    )
    monkeypatch.setattr(analyzer, "engine", BrokenConnectionEngine())

    assert analyzer.get_average_file_entropy() == 0.0


def test_latest_entropy_database_failure(monkeypatch):
    monkeypatch.setattr(
        analyzer, "get_window_start", lambda: "2026-12-16T00:00:00"
    )
    monkeypatch.setattr(analyzer, "engine", BrokenConnectionEngine())

    assert analyzer.latest_file_entropy() == 0.0


def test_event_counts_database_failure(monkeypatch):
    monkeypatch.setattr(
        analyzer, "get_window_start", lambda: "2026-12-16T00:00:00"
    )
    monkeypatch.setattr(analyzer, "engine", BrokenConnectionEngine())

    assert analyzer.get_event_counts() == (0, 0)


def test_process_metrics_database_failure(monkeypatch):
    monkeypatch.setattr(
        analyzer, "get_window_start", lambda: "2026-12-16T00:00:00"
    )
    monkeypatch.setattr(
        analyzer, "get_trusted_processes", lambda: {"python"}
    )

    session = BrokenSession()
    monkeypatch.setattr(
        analyzer, "SessionLocal", lambda: session
    )

    assert analyzer.get_process_metrics() == {
        "cpu_spike": 0.0,
        "unknown_process": 0,
    }
    assert session.closed is True
