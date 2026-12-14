
import json
import csv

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


def generate_json_report(incident):
    """Generate a JSON incident report."""

    reports_dir = get_reports_directory()

    report_path = reports_dir / "incident_report.json"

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
    """Generate a CSV incident report."""

    reports_dir = get_reports_directory()

    report_path = reports_dir / "incident_report.csv"

    # Store nested values such as lists and dictionaries as JSON.
    csv_data = {}

    for key, value in incident.items():

        if isinstance(value, (dict, list)):
            csv_data[key] = json.dumps(value)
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
