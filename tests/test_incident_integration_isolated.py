
import json
import shutil
import tempfile
from contextlib import ExitStack
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.models import Base, Incident, Alert
import app.detectors.file_monitor as fm


def run_isolated_incident_test():

    print("\n=== RDRS Isolated Incident Integration Test ===")

    with tempfile.TemporaryDirectory(prefix="rdrs_test_") as temp:

        temp_dir = Path(temp)
        database_path = temp_dir / "test_incident.db"
        source_file = temp_dir / "evidence.txt"
        quarantine_dir = temp_dir / "quarantine"
        reports_dir = temp_dir / "reports"

        # Create harmless test evidence.
        original_content = (
            "RDRS isolated integration test. "
            "This is harmless test evidence."
        )
        source_file.write_text(original_content, encoding="utf-8")

        # Create a completely separate SQLite database.
        test_engine = create_engine(
            f"sqlite:///{database_path.as_posix()}",
            connect_args={"check_same_thread": False},
            echo=False
        )

        TestSessionLocal = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=test_engine
        )

        Base.metadata.create_all(bind=test_engine)

        report_calls = []

        # This copy function writes only inside the temporary directory.
        def test_quarantine(file_path):

            source = Path(file_path)

            if not source.is_file():
                return None

            quarantine_dir.mkdir(parents=True, exist_ok=True)

            destination = quarantine_dir / source.name

            shutil.copy2(source, destination)

            if destination.exists():
                return str(destination)

            return None

        # Report functions are replaced with harmless test stubs.
        # This verifies that the incident flow calls both functions
        # without writing reports into the real project directory.
        def test_json_report(details):
            report_calls.append("JSON")
            return str(reports_dir / "test_report.json")

        def test_csv_report(details):
            report_calls.append("CSV")
            return str(reports_dir / "test_report.csv")

        try:

            with ExitStack() as stack:

                # Redirect all incident database sessions.
                stack.enter_context(
                    __import__("unittest.mock", fromlist=["patch"]).patch.object(
                        fm, "SessionLocal", TestSessionLocal
                    )
                )

                # Keep simulation mode enabled.
                stack.enter_context(
                    __import__("unittest.mock", fromlist=["patch"]).patch.object(
                        fm, "SIMULATION_MODE", True
                    )
                )

                # Supply only our harmless temporary evidence file.
                stack.enter_context(
                    __import__("unittest.mock", fromlist=["patch"]).patch.object(
                        fm, "get_recent_evidence",
                        return_value=[str(source_file)]
                    )
                )

                # Redirect quarantine into the temporary directory.
                stack.enter_context(
                    __import__("unittest.mock", fromlist=["patch"]).patch.object(
                        fm, "quarantine_file", side_effect=test_quarantine
                    )
                )

                # Redirect reports into the temporary directory.
                stack.enter_context(
                    __import__("unittest.mock", fromlist=["patch"]).patch.object(
                        fm, "REPORTS_DIR", reports_dir
                    )
                )

                stack.enter_context(
                    __import__("unittest.mock", fromlist=["patch"]).patch.object(
                        fm, "generate_json_report", side_effect=test_json_report
                    )
                )

                stack.enter_context(
                    __import__("unittest.mock", fromlist=["patch"]).patch.object(
                        fm, "generate_csv_report", side_effect=test_csv_report
                    )
                )

                print("Temporary database:", database_path)

                # Run the actual incident-generation function.
                result = fm.create_critical_incident(
                    score=95,
                    level="CRITICAL",
                    modifications=5,
                    renames=3,
                    entropy_value=7.9,
                    process_metrics={
                        "cpu_spike": 85.0,
                        "unknown_process": 2
                    }
                )

                assert result is not None, (
                    "Incident generation returned None."
                )

                assert result["level"] == "CRITICAL"
                assert result["score"] == 95

                print("Incident response result: PASSED")

                # Verify incident and alert in the temporary database.
                db = TestSessionLocal()

                try:

                    incidents = db.query(Incident).all()
                    alerts = db.query(Alert).all()

                    assert len(incidents) == 1, (
                        f"Expected 1 incident, got {len(incidents)}"
                    )

                    assert len(alerts) == 1, (
                        f"Expected 1 alert, got {len(alerts)}"
                    )

                    incident = incidents[0]
                    alert = alerts[0]

                    assert incident.level == "CRITICAL"
                    assert incident.score == 95
                    assert incident.status == "OPEN"

                    assert alert.level == "CRITICAL"
                    assert alert.score == 95
                    assert alert.incident_id == incident.id
                    assert alert.status == "OPEN"

                    stored_evidence = json.loads(
                        incident.evidence_files
                    )

                    assert len(stored_evidence) == 1

                    copied_evidence = Path(stored_evidence[0])

                    assert copied_evidence.exists()
                    assert copied_evidence.parent == quarantine_dir

                    print("Incident database record: PASSED")
                    print("Alert database record: PASSED")
                    print("Incident-alert relationship: PASSED")
                    print("Quarantine evidence path: PASSED")

                finally:
                    db.close()

                # Verify original evidence remains unchanged.
                assert source_file.exists()
                assert source_file.read_text(
                    encoding="utf-8"
                ) == original_content

                print("Original evidence preservation: PASSED")

                # Verify both report functions were called.
                assert sorted(report_calls) == ["CSV", "JSON"]

                print("JSON report function call: PASSED")
                print("CSV report function call: PASSED")

            print("\nALL ISOLATED INTEGRATION TESTS PASSED")

        finally:
            test_engine.dispose()


if __name__ == "__main__":
    run_isolated_incident_test()
