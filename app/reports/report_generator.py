
import csv
import json
import re

from pathlib import Path

from app.core.config import load_config


def get_reports_directory():
    """Get the configured reports directory."""

    config = load_config()
    reports_dir = Path(config["reports_dir"])

    reports_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    return reports_dir


def get_report_filename(incident, extension):
    """
    Generate a unique filename for each incident.

    Uses the incident UUID when available to avoid
    overwriting reports from previous incidents.
    """

    incident_id = str(
        incident.get("incident_id", "unknown")
    )

    timestamp = str(
        incident.get("timestamp", "unknown")
    )

    # Make the timestamp safe for Windows filenames.
    safe_timestamp = re.sub(
        r"[^a-zA-Z0-9_-]",
        "_",
        timestamp
    )

    safe_id = re.sub(
        r"[^a-zA-Z0-9_-]",
        "_",
        incident_id
    )

    return (
        f"incident_{safe_timestamp}_{safe_id}.{extension}"
    )


def generate_json_report(incident):
    """Generate a unique JSON incident report."""

    reports_dir = get_reports_directory()

    filename = get_report_filename(
        incident,
        "json"
    )

    report_path = reports_dir / filename

    with report_path.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            incident,
            file,
            indent=4,
            ensure_ascii=False
        )

    return str(report_path)


def generate_csv_report(incident):
    """Generate a unique CSV incident report."""

    reports_dir = get_reports_directory()

    filename = get_report_filename(
        incident,
        "csv"
    )

    report_path = reports_dir / filename

    # Convert nested values into JSON strings.
    csv_data = {}

    for key, value in incident.items():

        if isinstance(value, (dict, list)):
            csv_data[key] = json.dumps(
                value,
                ensure_ascii=False
            )

        else:
            csv_data[key] = value

    with report_path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=csv_data.keys()
        )

        writer.writeheader()
        writer.writerow(csv_data)

    return str(report_path)
