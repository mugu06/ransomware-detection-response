import pytest
import app.main as service


def test_main_starts_and_stops_monitor(monkeypatch):
    calls = []

    monkeypatch.setattr(service, "init_db", lambda: calls.append("init_db"))
    monkeypatch.setattr(
        service,
        "load_config",
        lambda: {
            "simulation_mode": True,
            "watch_paths": ["data/sandbox"],
        },
    )
    monkeypatch.setattr(
        service,
        "start_monitor",
        lambda path: calls.append(("start", path)),
    )
    monkeypatch.setattr(
        service,
        "stop_monitor",
        lambda: calls.append("stop"),
    )

    def interrupt_sleep(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(service.time, "sleep", interrupt_sleep)

    service.main()

    assert calls == [
        "init_db",
        ("start", "data/sandbox"),
        "stop",
    ]


def test_main_rejects_disabled_simulation_mode(monkeypatch):
    calls = []

    monkeypatch.setattr(service, "init_db", lambda: calls.append("init_db"))
    monkeypatch.setattr(
        service,
        "load_config",
        lambda: {
            "simulation_mode": False,
            "watch_paths": ["data/sandbox"],
        },
    )

    with pytest.raises(RuntimeError, match="simulation_mode=true"):
        service.main()

    assert calls == ["init_db"]


def test_main_stops_monitor_if_startup_fails(monkeypatch):
    calls = []

    monkeypatch.setattr(service, "init_db", lambda: None)
    monkeypatch.setattr(
        service,
        "load_config",
        lambda: {
            "simulation_mode": True,
            "watch_paths": ["data/sandbox"],
        },
    )

    def fail_start(path):
        calls.append(("start", path))
        raise RuntimeError("Monitor startup failed")

    monkeypatch.setattr(service, "start_monitor", fail_start)
    monkeypatch.setattr(
        service,
        "stop_monitor",
        lambda: calls.append("stop"),
    )

    with pytest.raises(RuntimeError, match="Monitor startup failed"):
        service.main()

    assert calls == [
        ("start", "data/sandbox"),
        "stop",
    ]
