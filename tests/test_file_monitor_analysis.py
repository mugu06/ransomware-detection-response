import app.detectors.file_monitor as fm


def test_analyze_threat_returns_normal_result(monkeypatch):
    monkeypatch.setattr(fm, "get_event_counts", lambda: (5, 2))
    monkeypatch.setattr(fm, "get_average_file_entropy", lambda: 6.5)
    monkeypatch.setattr(
        fm, "get_cached_process_metrics",
        lambda: {"cpu_spike": 10.0, "unknown_process": 1},
    )
    monkeypatch.setattr(fm, "calculate_threat_score", lambda **kwargs: 30)
    monkeypatch.setattr(fm, "threat_level", lambda score: "NORMAL")

    saved = []
    monkeypatch.setattr(
        fm, "save_threat_score",
        lambda *args: saved.append(args),
    )

    result = fm.analyze_threat()

    assert result["score"] == 30
    assert result["level"] == "NORMAL"
    assert result["modifications"] == 5
    assert result["renames"] == 2
    assert len(saved) == 1


def test_analyze_threat_creates_critical_incident(monkeypatch):
    monkeypatch.setattr(fm, "get_event_counts", lambda: (20, 10))
    monkeypatch.setattr(fm, "get_average_file_entropy", lambda: 8.0)
    monkeypatch.setattr(
        fm, "get_cached_process_metrics",
        lambda: {"cpu_spike": 90.0, "unknown_process": 5},
    )
    monkeypatch.setattr(fm, "calculate_threat_score", lambda **kwargs: 95)
    monkeypatch.setattr(fm, "threat_level", lambda score: "CRITICAL")
    monkeypatch.setattr(fm, "save_threat_score", lambda *args: None)

    incidents = []
    monkeypatch.setattr(
        fm, "create_critical_incident",
        lambda *args: incidents.append(args),
    )

    result = fm.analyze_threat()

    assert result["level"] == "CRITICAL"
    assert result["score"] == 95
    assert len(incidents) == 1


def test_analyze_threat_handles_exception(monkeypatch):
    monkeypatch.setattr(
        fm, "get_event_counts",
        lambda: (_ for _ in ()).throw(RuntimeError("Test failure")),
    )

    assert fm.analyze_threat() is None
