
import uuid
from datetime import datetime

from app.core.config import load_config


def create_incident(
    score,
    level,
    modifications,
    renames,
    evidence_files=None,
    process_metrics=None
):
    """
    Create a structured incident report.

    This function does not terminate processes,
    delete files, or modify original evidence.
    """

    config = load_config()

    incident = {
        "incident_id": str(uuid.uuid4()),
        "timestamp": datetime.now().astimezone().isoformat(),
        "score": int(score),
        "level": str(level),
        "modifications": int(modifications),
        "renames": int(renames),
        "status": "OPEN",
        "description": (
            "Potential ransomware-like file activity detected. "
            "Further investigation is required."
        ),
        "evidence_files": evidence_files or [],
        "process_metrics": process_metrics or {
            "cpu_spike": 0.0,
            "unknown_process": 0
        },
        "simulation_mode": bool(config["simulation_mode"]),
        "response_actions": [
            "Threat activity recorded",
            "Evidence copy attempted",
            "Original files preserved",
            "No processes terminated"
        ]
    }

    return incident
