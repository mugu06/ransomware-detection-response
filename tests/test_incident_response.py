
import uuid
from datetime import datetime

import app.reports.incident_response as ir


def test_create_incident_returns_required_fields(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": True},
    )

    incident = ir.create_incident(
        score=90,
        level="CRITICAL",
        modifications=5,
        renames=3,
    )

    assert incident["score"] == 90
    assert incident["level"] == "CRITICAL"
    assert incident["modifications"] == 5
    assert incident["renames"] == 3
    assert incident["status"] == "OPEN"
    assert incident["simulation_mode"] is True


def test_create_incident_generates_valid_uuid(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": True},
    )

    incident = ir.create_incident(80, "CRITICAL", 4, 2)

    parsed_uuid = uuid.UUID(incident["incident_id"])

    assert str(parsed_uuid) == incident["incident_id"]


def test_create_incident_timestamp_is_valid(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": True},
    )

    incident = ir.create_incident(50, "WARNING", 2, 1)

    parsed_timestamp = datetime.fromisoformat(
        incident["timestamp"]
    )

    assert parsed_timestamp.tzinfo is not None


def test_create_incident_preserves_evidence(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": True},
    )

    evidence = ["sandbox/file1.txt", "sandbox/file2.txt"]

    incident = ir.create_incident(
        90,
        "CRITICAL",
        5,
        3,
        evidence_files=evidence,
    )

    assert incident["evidence_files"] == evidence


def test_create_incident_preserves_process_metrics(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": True},
    )

    metrics = {
        "cpu_spike": 85.5,
        "unknown_process": 2,
    }

    incident = ir.create_incident(
        90,
        "CRITICAL",
        5,
        3,
        process_metrics=metrics,
    )

    assert incident["process_metrics"] == metrics


def test_create_incident_default_values(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": False},
    )

    incident = ir.create_incident(20, "NORMAL", 0, 0)

    assert incident["evidence_files"] == []
    assert incident["process_metrics"] == {
        "cpu_spike": 0.0,
        "unknown_process": 0,
    }
    assert incident["simulation_mode"] is False


def test_create_incident_preserves_original_evidence(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": True},
    )

    evidence = ["sandbox/important.txt"]
    original_evidence = evidence.copy()

    ir.create_incident(
        90,
        "CRITICAL",
        5,
        3,
        evidence_files=evidence,
    )

    assert evidence == original_evidence


def test_create_incident_response_actions(monkeypatch):
    monkeypatch.setattr(
        ir,
        "load_config",
        lambda: {"simulation_mode": True},
    )

    incident = ir.create_incident(90, "CRITICAL", 5, 3)

    actions = incident["response_actions"]

    assert "Threat activity recorded" in actions
    assert "Evidence copy attempted" in actions
    assert "Original files preserved" in actions
    assert "No processes terminated" in actions
