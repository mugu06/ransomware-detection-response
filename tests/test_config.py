import pytest
import yaml

from app.core import config


def write_config(tmp_path, monkeypatch, data):
    config_file = tmp_path / "config.yaml"
    config_file.write_text(
        yaml.safe_dump(data),
        encoding="utf-8"
    )
    monkeypatch.setattr(config, "CONFIG_PATH", config_file)
    return config_file


def test_default_configuration_when_file_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(
        config, "CONFIG_PATH", tmp_path / "missing.yaml"
    )

    result = config.load_config()

    assert result["simulation_mode"] is True
    assert result["analysis_window_seconds"] == 60
    assert result["thresholds"]["entropy"] == 3.0


def test_custom_configuration_loads(tmp_path, monkeypatch):
    write_config(
        tmp_path,
        monkeypatch,
        {
            "watch_paths": ["data/sandbox"],
            "simulation_mode": True,
            "analysis_window_seconds": 120,
            "thresholds": {"entropy": 7.2}
        }
    )

    result = config.load_config()

    assert result["analysis_window_seconds"] == 120
    assert result["thresholds"]["entropy"] == 7.2
    assert result["thresholds"]["modifications"] == 3


def test_empty_watch_paths_are_rejected(tmp_path, monkeypatch):
    write_config(
        tmp_path, monkeypatch,
        {"watch_paths": []}
    )

    with pytest.raises(ValueError, match="watch_paths"):
        config.load_config()


def test_invalid_analysis_window_is_rejected(tmp_path, monkeypatch):
    write_config(
        tmp_path, monkeypatch,
        {"analysis_window_seconds": 0}
    )

    with pytest.raises(ValueError, match="analysis_window_seconds"):
        config.load_config()


def test_boolean_analysis_window_is_rejected(tmp_path, monkeypatch):
    write_config(
        tmp_path, monkeypatch,
        {"analysis_window_seconds": True}
    )

    with pytest.raises(ValueError, match="analysis_window_seconds"):
        config.load_config()


def test_invalid_simulation_mode_is_rejected(tmp_path, monkeypatch):
    write_config(
        tmp_path, monkeypatch,
        {"simulation_mode": "true"}
    )

    with pytest.raises(ValueError, match="simulation_mode"):
        config.load_config()


def test_negative_threshold_is_rejected(tmp_path, monkeypatch):
    write_config(
        tmp_path, monkeypatch,
        {"thresholds": {"entropy": -1}}
    )

    with pytest.raises(ValueError, match="entropy"):
        config.load_config()


def test_boolean_threshold_is_rejected(tmp_path, monkeypatch):
    write_config(
        tmp_path, monkeypatch,
        {"thresholds": {"modifications": True}}
    )

    with pytest.raises(ValueError, match="modifications"):
        config.load_config()


def test_invalid_trusted_process_list_is_rejected(tmp_path, monkeypatch):
    write_config(
        tmp_path, monkeypatch,
        {"trusted_processes": "python"}
    )

    with pytest.raises(ValueError, match="trusted_processes"):
        config.load_config()


def test_trusted_processes_are_normalized(tmp_path, monkeypatch):
    write_config(
        tmp_path,
        monkeypatch,
        {
            "trusted_processes": ["Python.EXE"],
            "trusted_process_names": ["  CMD.EXE  "]
        }
    )

    result = config.get_trusted_processes()

    assert result == {"python.exe", "cmd.exe"}