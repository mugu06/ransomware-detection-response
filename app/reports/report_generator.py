import json
import csv


def generate_json_report(incident):

    with open(
        "generated_reports/incident_report.json",
        "w"
    ) as file:

        json.dump(
            incident,
            file,
            indent=4
        )


def generate_csv_report(incident):

    with open(
        "generated_reports/incident_report.csv",
        "w",
        newline=""
    ) as file:

        writer = csv.writer(file)

        writer.writerow(
            incident.keys()
        )

        writer.writerow(
            incident.values()
        )