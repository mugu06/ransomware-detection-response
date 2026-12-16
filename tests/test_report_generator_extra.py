from pathlib import Path

import app.reports.report_generator as report_generator


def test_get_reports_directory_creates_nested_directory(
    tmp_path, monkeypatch
):
    reports_path = tmp_path / "nested" / "reports"

    monkeypatch.setattr(
        report_generator,
        "load_config",
        lambda: {"reports_dir": str(reports_path)}
    )

    result = report_generator.get_reports_directory()

    assert result == reports_path
    assert result.exists()
    assert result.is_dir()


def test_report_filename_sanitizes_incident_values():
    incident = {
        "incident_id": "abc/123:456",
        "timestamp": "2026-12-16 10:30:45"
    }

    filename = report_generator.get_report_filename(
        incident, "json"
    )

    assert "/" not in filename
    assert ":" not in filename
    assert filename.endswith(".json")


def test_report_filename_handles_missing_values():
    filename = report_generator.get_report_filename(
        {}, "csv"
    )

    assert filename == "incident_unknown_unknown.csv"
