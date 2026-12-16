import pytest

import app.core.entropy as entropy


def test_empty_data_entropy():
    assert entropy.calculate_entropy(b"") == 0.0


def test_repeated_bytes_entropy():
    assert entropy.calculate_entropy(b"A" * 100) == 0.0


def test_uniform_bytes_entropy():
    assert entropy.calculate_entropy(bytes(range(256))) == 8.0


def test_missing_file_entropy(tmp_path):
    assert entropy.file_entropy(tmp_path / "missing.txt") == 0.0


def test_directory_entropy(tmp_path):
    assert entropy.file_entropy(tmp_path) == 0.0


def test_file_read_os_error(tmp_path, monkeypatch):
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"sample")

    def fail_open(*args, **kwargs):
        raise OSError("simulated read failure")

    monkeypatch.setattr(entropy.Path, "open", fail_open)

    assert entropy.file_entropy(file_path) == 0.0


def test_unexpected_entropy_error(tmp_path, monkeypatch):
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"sample")

    monkeypatch.setattr(
        entropy,
        "calculate_entropy",
        lambda data: (_ for _ in ()).throw(ValueError("simulated error")),
    )

    assert entropy.file_entropy(file_path) == 0.0
