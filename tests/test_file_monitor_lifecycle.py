import json
import pytest

import app.detectors.file_monitor as fm


def test_get_monitor_status_handles_invalid_json(tmp_path, monkeypatch):
    status_file = tmp_path / "monitor_status.json"
    status_file.write_text("{invalid json", encoding="utf-8")
    monkeypatch.setattr(fm, "MONITOR_STATUS_FILE", status_file)

    assert fm.get_monitor_status() == {
        "file_monitor_running": False,
        "process_monitor_running": False,
    }


def test_start_monitor_rolls_back_when_observer_start_fails(
    tmp_path, monkeypatch
):
    class FakeObserver:
        def schedule(self, *args, **kwargs):
            pass

        def start(self):
            raise RuntimeError("Observer startup failed")

        def is_alive(self):
            return False

    monkeypatch.setattr(fm, "Observer", FakeObserver)
    monkeypatch.setattr(fm, "_observer", None)
    monkeypatch.setattr(fm, "_process_thread", None)
    monkeypatch.setattr(fm, "_analysis_thread", None)
    monkeypatch.setattr(
        fm, "MONITOR_STATUS_FILE",
        tmp_path / "monitor_status.json",
    )

    with pytest.raises(RuntimeError, match="Observer startup failed"):
        fm.start_monitor(tmp_path)

    assert fm._observer is None
    assert fm._process_thread is None
    assert fm._process_stop.is_set()


def test_start_monitor_rolls_back_when_thread_start_fails(
    tmp_path, monkeypatch
):
    class FakeObserver:
        def __init__(self):
            self.alive = False

        def schedule(self, *args, **kwargs):
            pass

        def start(self):
            self.alive = True

        def stop(self):
            self.alive = False

        def join(self, timeout=None):
            pass

        def is_alive(self):
            return self.alive

    class FakeThread:
        def __init__(self, *args, **kwargs):
            self.alive = False

        def start(self):
            raise RuntimeError("Thread startup failed")

        def is_alive(self):
            return self.alive

    monkeypatch.setattr(fm, "Observer", FakeObserver)
    monkeypatch.setattr(fm.threading, "Thread", FakeThread)
    monkeypatch.setattr(fm, "_observer", None)
    monkeypatch.setattr(fm, "_process_thread", None)
    monkeypatch.setattr(fm, "_analysis_thread", None)
    
    monkeypatch.setattr(
        fm, "MONITOR_STATUS_FILE",
        tmp_path / "monitor_status.json",
    )

    with pytest.raises(RuntimeError, match="Thread startup failed"):
        fm.start_monitor(tmp_path)

    assert fm._observer is None
    assert fm._process_thread is None
    assert fm._analysis_thread is None

def test_stop_monitor_preserves_components_that_refuse_to_stop(
    monkeypatch
):
    class StuckComponent:
        def is_alive(self):
            return True

        def stop(self):
            pass

        def join(self, timeout=None):
            pass

    observer = StuckComponent()
    process_thread = StuckComponent()

    monkeypatch.setattr(fm, "_observer", observer)
    monkeypatch.setattr(fm, "_process_thread", process_thread)
    monkeypatch.setattr(fm, "_analysis_thread", None)
    fm.stop_monitor()

    assert fm._observer is observer
    assert fm._process_thread is process_thread
    assert fm._process_stop.is_set()
