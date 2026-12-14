
from pathlib import Path

from app.reports.incident_response import create_incident
from app.reports.report_generator import (
    generate_json_report,
    generate_csv_report
)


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


def test_json_report():

    incident = create_incident(
        score=75,
        level="CRITICAL",
        modifications=5,
        renames=3
    )

    report_path = Path(
        generate_json_report(incident)
    )

    assert report_path.exists()
    assert report_path.stat().st_size > 0


def test_csv_report():

    incident = create_incident(
        score=75,
        level="CRITICAL",
        modifications=5,
        renames=3
    )

    report_path = Path(
        generate_csv_report(incident)
    )

    assert report_path.exists()
    assert report_path.stat().st_size > 0
# python -m pytest tests/test_reports.py -v