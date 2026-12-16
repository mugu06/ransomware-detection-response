from contextlib import nullcontext
from types import SimpleNamespace

import app.detectors.process_monitor as monitor


class FakeProcess:
    def __init__(self, pid, name="sample.exe"):
        self.pid = pid
        self._name = name

    def cpu_percent(self, interval=None):
        return 12.345

    def oneshot(self):
        return nullcontext()

    def name(self):
        return self._name

    def memory_percent(self):
        return 5.5

    def memory_info(self):
        return SimpleNamespace(rss=102400)

    def exe(self):
        return "C:\\sample.exe"

    def ppid(self):
        return 100

    def parent(self):
        return FakeProcess(100, "explorer.exe")

    def io_counters(self):
        return SimpleNamespace(write_bytes=4096)


def test_get_processes_collects_metadata(monkeypatch):
    process = FakeProcess(1234)

    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda: [process]
    )
    monkeypatch.setattr(monitor.time, "sleep", lambda value: None)

    result = monitor.get_processes(sample_interval=0)

    assert len(result) == 1
    assert result[0]["pid"] == 1234
    assert result[0]["name"] == "sample.exe"
    assert result[0]["executable_path"] == "C:\\sample.exe"
    assert result[0]["parent_pid"] == 100
    assert result[0]["parent_name"] == "explorer.exe"
    assert result[0]["cpu_percent"] == 12.35
    assert result[0]["memory_percent"] == 5.5
    assert result[0]["memory_rss"] == 102400
    assert result[0]["disk_write_bytes"] == 4096


def test_get_processes_skips_idle_and_inaccessible_processes(monkeypatch):
    idle = FakeProcess(0)
    inaccessible = FakeProcess(2000)

    def denied_cpu(interval=None):
        raise monitor.psutil.AccessDenied(pid=2000)

    inaccessible.cpu_percent = denied_cpu

    valid = FakeProcess(3000)

    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda: [idle, inaccessible, valid]
    )
    monkeypatch.setattr(monitor.time, "sleep", lambda value: None)

    result = monitor.get_processes(sample_interval=0)

    assert len(result) == 1
    assert result[0]["pid"] == 3000


def test_get_processes_handles_optional_metadata_errors(monkeypatch):
    process = FakeProcess(4000)

    def denied():
        raise monitor.psutil.AccessDenied(pid=4000)

    process.exe = denied
    process.ppid = denied
    process.io_counters = denied

    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda: [process]
    )
    monkeypatch.setattr(monitor.time, "sleep", lambda value: None)

    result = monitor.get_processes(sample_interval=0)

    assert len(result) == 1
    assert result[0]["executable_path"] is None
    assert result[0]["parent_pid"] is None
    assert result[0]["parent_name"] is None
    assert result[0]["disk_write_bytes"] is None


def test_get_processes_skips_process_that_disappears(monkeypatch):
    process = FakeProcess(5000)

    def disappeared():
        raise monitor.psutil.NoSuchProcess(pid=5000)

    process.memory_percent = disappeared

    monkeypatch.setattr(
        monitor.psutil,
        "process_iter",
        lambda: [process]
    )
    monkeypatch.setattr(monitor.time, "sleep", lambda value: None)

    result = monitor.get_processes(sample_interval=0)

    assert result == []
