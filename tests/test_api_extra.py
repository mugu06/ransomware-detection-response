import yaml
import pytest

from fastapi.testclient import TestClient
from app.api import main as api


client = TestClient(api.app)


def test_dashboard_returns_page():
    response = client.get("/")
    assert response.status_code == 200


def test_events_rejects_invalid_date_range():
    response = client.get(
        "/events",
        params={
            "start_date": "2026-12-10T00:00:00",
            "end_date": "2026-12-01T00:00:00",
        },
    )
    assert response.status_code == 400


def test_scores_clamps_limit():
    response = client.get("/scores", params={"limit": 999})
    assert response.status_code == 200
    assert len(response.json()["scores"]) <= 200


def test_incidents_supports_filters():
    response = client.get(
        "/incidents",
        params={"level": "critical", "status": "open"},
    )
    assert response.status_code == 200
    assert "incidents" in response.json()


def test_reports_filters_and_ignores_other_files(tmp_path, monkeypatch):
    (tmp_path / "sample.json").write_text("{}", encoding="utf-8")
    (tmp_path / "sample.csv").write_text("id,value\n1,2\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignore", encoding="utf-8")

    monkeypatch.setattr(
        api, "load_config",
        lambda: {"reports_dir": str(tmp_path)},
    )

    response = client.get("/reports", params={"format": "csv"})

    assert response.status_code == 200
    reports = response.json()["reports"]
    assert len(reports) == 1
    assert reports[0]["name"] == "sample.csv"


def test_reports_rejects_invalid_date_range():
    response = client.get(
        "/reports",
        params={
            "start_date": "2026-12-10T00:00:00",
            "end_date": "2026-12-01T00:00:00",
        },
    )
    assert response.status_code == 400


def test_download_report_validates_filename_and_extension(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        api, "load_config",
        lambda: {"reports_dir": str(tmp_path)},
    )

    invalid_extension = client.get("/reports/download/notes.txt")
    assert invalid_extension.status_code == 400

    missing_file = client.get("/reports/download/missing.json")
    assert missing_file.status_code == 404


def test_download_report_returns_file(tmp_path, monkeypatch):
    report = tmp_path / "sample.json"
    report.write_text('{"result": "ok"}', encoding="utf-8")

    monkeypatch.setattr(
        api, "load_config",
        lambda: {"reports_dir": str(tmp_path)},
    )

    response = client.get("/reports/download/sample.json")

    assert response.status_code == 200
    assert response.json() == {"result": "ok"}


def test_manual_scan_returns_error_when_analysis_fails(monkeypatch):
    monkeypatch.setattr(api, "analyze_threat", lambda: None)

    response = client.post("/scan")

    assert response.status_code == 500


def test_settings_rejects_unsupported_threshold(monkeypatch):
    response = client.post(
        "/settings",
        json={"thresholds": {"unknown_setting": 10}},
    )
    assert response.status_code == 400


def test_settings_rejects_negative_threshold(monkeypatch):
    response = client.post(
        "/settings",
        json={"thresholds": {"entropy": -1}},
    )
    assert response.status_code == 400


def test_settings_update_uses_temporary_config(tmp_path, monkeypatch):
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "simulation_mode: true\nanalysis_window_seconds: 60\nthresholds: {}\n",
        encoding="utf-8",
    )

    config = {
        "analysis_window_seconds": 60,
        "thresholds": {},
        "simulation_mode": True,
        "watch_paths": ["data/sandbox"],
    }

    monkeypatch.setattr(api, "CONFIG_PATH", config_path)
    monkeypatch.setattr(api, "load_config", lambda: config)

    response = client.post(
        "/settings",
        json={
            "analysis_window_seconds": 120,
            "thresholds": {"entropy": 7.5},
        },
    )

    assert response.status_code == 200

    saved = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert saved["analysis_window_seconds"] == 120
    assert saved["thresholds"]["entropy"] == 7.5
    assert saved["simulation_mode"] is True


def test_settings_rejects_invalid_analysis_window():
    response = client.post(
        "/settings",
        json={"analysis_window_seconds": 5},
    )
    assert response.status_code == 422
