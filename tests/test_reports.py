
import csv
import json
from pathlib import Path

import app.reports.report_generator as report_generator
from app.reports.incident_response import create_incident


def test_incident_creation():
    incident = create_incident(
        score=75,
        level="CRITICAL",
        modifications=5,
        renames=3,
        evidence_files=["data/sandbox/test.txt"],
        process_metrics={
            "cpu_spike": 0.0,
            "unknown_process": 0
        }
    )

    assert incident["score"] == 75
    assert incident["level"] == "CRITICAL"
    assert incident["status"] == "OPEN"
    assert incident["simulation_mode"] is True
    assert "incident_id" in incident


def test_json_report(tmp_path, monkeypatch):
    monkeypatch.setattr(
        report_generator,
        "get_reports_directory",
        lambda: tmp_path
    )

    incident = create_incident(
        score=75,
        level="CRITICAL",
        modifications=5,
        renames=3
    )

    report_path = Path(
        report_generator.generate_json_report(incident)
    )

    assert report_path.exists()
    assert report_path.parent == tmp_path

    with report_path.open(encoding="utf-8") as file:
        saved_data = json.load(file)

    assert saved_data["score"] == 75
    assert saved_data["level"] == "CRITICAL"


def test_csv_report(tmp_path, monkeypatch):
    monkeypatch.setattr(
        report_generator,
        "get_reports_directory",
        lambda: tmp_path
    )

    incident = create_incident(
        score=75,
        level="CRITICAL",
        modifications=5,
        renames=3
    )

    report_path = Path(
        report_generator.generate_csv_report(incident)
    )

    assert report_path.exists()
    assert report_path.parent == tmp_path

    with report_path.open(
        newline="",
        encoding="utf-8"
    ) as file:
        saved_data = next(csv.DictReader(file))

    assert saved_data["score"] == "75"
    assert saved_data["level"] == "CRITICAL"
