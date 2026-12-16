
from pathlib import Path

import app.detectors.file_monitor as fm


def test_quarantine_file(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    quarantine = tmp_path / "quarantine"

    sandbox.mkdir()

    test_file = sandbox / "safe_test.txt"
    original_content = "Harmless RDRS quarantine test."
    test_file.write_text(original_content, encoding="utf-8")

    monkeypatch.setattr(fm, "QUARANTINE_DIR", quarantine)
    monkeypatch.setattr(fm, "SIMULATION_MODE", True)

    result = fm.quarantine_file(test_file)

    copied_files = list(quarantine.glob("safe_test_*"))

    assert result is not None
    assert Path(result).exists()
    assert test_file.exists()
    assert test_file.read_text(encoding="utf-8") == original_content
    assert len(copied_files) == 1
    assert copied_files[0].read_text(encoding="utf-8") == original_content
