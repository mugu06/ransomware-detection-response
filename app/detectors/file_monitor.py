
import time
import shutil

from pathlib import Path
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from app.database.db import SessionLocal

from app.database.models import (
    FileEvent,
    Alert,
    Incident
)

from app.core.logger import get_logger
from app.core.entropy import file_entropy

from app.detectors.threat_analyzer import (
    get_event_counts
)

from app.detectors.detection_engine import (
    calculate_threat_score,
    threat_level
)

from app.reports.incident_response import (
    create_incident
)

from app.reports.report_generator import (
    generate_json_report,
    generate_csv_report
)


logger = get_logger()


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

QUARANTINE_DIR = Path("data/quarantine")


# --------------------------------------------------
# QUARANTINE FILE
# --------------------------------------------------

def quarantine_file(file_path):

    source = Path(file_path)

    logger.warning(
        f"Attempting quarantine: {source}"
    )

    if not source.exists():

        logger.error(
            f"File does not exist: {source}"
        )

        return False

    try:

        QUARANTINE_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        destination = QUARANTINE_DIR / source.name

        # Avoid overwriting an existing quarantined file
        if destination.exists():

            timestamp = datetime.now().strftime(
                "%Y%m%d_%H%M%S_%f"
            )

            destination = (
                QUARANTINE_DIR /
                f"{source.stem}_{timestamp}{source.suffix}"
            )

        shutil.copy2(
            str(source),
            str(destination)
        )

        logger.warning(
            f"QUARANTINED SUCCESSFULLY: {destination}"
        )

        return True

    except Exception as e:

        logger.exception(
            f"Quarantine failed for {source}: {e}"
        )

        return False


# --------------------------------------------------
# SAVE FILE EVENT
# --------------------------------------------------

def save_event(mode, event):

    db = SessionLocal()

    entropy_value = 0

    try:
  
        # Determine correct file path
        if mode == "RENAME":

            file_path = event.dest_path

        else:

            file_path = event.src_path

        # Calculate entropy for modified files
        if mode == "MODIFY":

            try:

                entropy_value = file_entropy(
                    event.src_path
                )

            except (FileNotFoundError, PermissionError, OSError) as e:

                logger.warning(
                    f"Could not calculate entropy: {e}"
                )

        file_event = FileEvent(

            event_type=mode,

            file_path=str(file_path),

            timestamp=datetime.now().isoformat(),

            entropy=entropy_value

        )

        db.add(file_event)

        db.commit()

        logger.info(
            f"Database Event Saved: {mode} - {file_path}"
        )

        return file_event.id

    except Exception as e:

        db.rollback()

        logger.exception(
            f"Database event saving failed: {e}"
        )

        return None

    finally:

        db.close()


# --------------------------------------------------
# CHECK EXISTING CRITICAL INCIDENT
# --------------------------------------------------

def critical_incident_exists():

    db = SessionLocal()

    try:

        incident = (
            db.query(Incident)
            .filter(
                Incident.level == "CRITICAL",
                Incident.status == "OPEN"
            )
            .first()
        )

        return incident is not None

    except Exception as e:

        logger.exception(
            f"Incident status check failed: {e}"
        )

        return False

    finally:

        db.close()


# --------------------------------------------------
# THREAT ANALYSIS
# --------------------------------------------------

def analyze_threat():

    try:

        # Get event counts
        modify, rename = get_event_counts()

        logger.info(
            f"Window Modify={modify} Rename={rename}"
        )

        entropy_value = 0

        db = SessionLocal()

        try:

            latest_event = (
                db.query(FileEvent)
                .order_by(FileEvent.id.desc())
                .first()
            )

            if latest_event:

                entropy_value = (
                    latest_event.entropy or 0
                )

        finally:

            db.close()

        # Calculate threat score
        score = calculate_threat_score(

            modifications=modify,

            renames=rename,

            entropy=entropy_value

        )

        level = threat_level(score)

        logger.info(
            f"Entropy={entropy_value}"
        )

        logger.info(
            f"Threat Score={score} Level={level}"
        )

        # --------------------------------------------------
        # CRITICAL THREAT DETECTED
        # --------------------------------------------------

        if level == "CRITICAL":

            logger.warning(
                "CRITICAL THREAT DETECTED!"
            )

            # Avoid creating duplicate open incidents
            if critical_incident_exists():

                logger.warning(
                    "An open critical incident already exists."
                )

                return

            # Find latest event
            critical_db = SessionLocal()

            try:

                latest_event = (
                    critical_db.query(FileEvent)
                    .order_by(FileEvent.id.desc())
                    .first()
                )

                if latest_event:

                    logger.warning(
                        f"Suspicious File: {latest_event.file_path}"
                    )

                    quarantine_file(
                        latest_event.file_path
                    )

            finally:

                critical_db.close()

            # Create incident information
            incident = create_incident(

                score,

                level,

                modify,

                rename

            )

            if not incident:

                logger.error(
                    "Incident creation failed."
                )

                return

            # Save alert and incident
            db = SessionLocal()

            try:

                alert_record = Alert(

                    timestamp=datetime.now().isoformat(),

                    level=level,

                    score=score,

                    message=(
                        "Potential ransomware activity detected"
                    )

                )

                incident_record = Incident(

                    timestamp=datetime.now().isoformat(),

                    level=level,

                    score=score,

                    modifications=modify,

                    renames=rename,

                    status="OPEN"

                )
                logger.warning(
                    "Attempting to save alert and incident"
                )
                db.add(alert_record)

                db.add(incident_record)

                db.commit()

                logger.warning(
                    "Alert and incident saved successfully."
                )

            except Exception as e:

                db.rollback()

                logger.exception(
                    f"Failed to save incident: {e}"
                )

                return

            finally:

                db.close()

            # Generate reports
            try:

                generate_json_report(
                    incident
                )

                logger.info(
                    "JSON report generated."
                )

                generate_csv_report(
                    incident
                )

                logger.info(
                    "CSV report generated."
                )

            except Exception as e:

                logger.exception(
                    f"Report generation failed: {e}"
                )

            logger.warning(
                f"CRITICAL INCIDENT: {incident}"
            )

    except Exception as e:

        logger.exception(
            f"Threat analysis failed: {e}"
        )


# --------------------------------------------------
# FILE MONITOR EVENT HANDLER
# --------------------------------------------------

class FileMonitor(FileSystemEventHandler):

    # --------------------------------------------------
    # FILE CREATED
    # --------------------------------------------------

    def on_created(self, event):

        if event.is_directory:
            return

        save_event(
            "CREATE",
            event
        )

        analyze_threat()

        logger.info(
            f"[CREATE] {event.src_path}"
        )

    # --------------------------------------------------
    # FILE MODIFIED
    # --------------------------------------------------

    def on_modified(self, event):

        if event.is_directory:
            return

        save_event(
            "MODIFY",
            event
        )

        analyze_threat()

        logger.info(
            f"[MODIFY] {event.src_path}"
        )

    # --------------------------------------------------
    # FILE DELETED
    # --------------------------------------------------

    def on_deleted(self, event):

        if event.is_directory:
            return

        save_event(
            "DELETE",
            event
        )

        analyze_threat()

        logger.info(
            f"[DELETE] {event.src_path}"
        )

    # --------------------------------------------------
    # FILE RENAMED / MOVED
    # --------------------------------------------------

    def on_moved(self, event):

        if event.is_directory:
            return

        save_event(
            "RENAME",
            event
        )

        analyze_threat()

        logger.info(
            f"[RENAME] {event.src_path} -> {event.dest_path}"
        )


# --------------------------------------------------
# START FILE MONITOR
# --------------------------------------------------

def start_monitor(path):

    monitor_path = Path(path)

    if not monitor_path.exists():

        raise FileNotFoundError(
            f"Monitoring directory does not exist: {path}"
        )

    observer = Observer()

    observer.schedule(

        FileMonitor(),

        str(monitor_path),

        recursive=True

    )

    observer.start()

    logger.info(
        f"Monitoring Started: {monitor_path.resolve()}"
    )

    try:

        while True:

            time.sleep(1)

    except KeyboardInterrupt:

        logger.info(
            "Stopping file monitor..."
        )

        observer.stop()

    finally:

        observer.join()

        logger.info(
            "File monitor stopped."
        )
