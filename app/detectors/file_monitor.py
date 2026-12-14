
import json
import shutil
import threading
import time

from pathlib import Path
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from app.core.config import load_config
from app.core.logger import get_logger
from app.core.entropy import file_entropy

from app.database.db import SessionLocal
from app.database.models import (
    FileEvent,
    Process,
    ThreatScore,
    Alert,
    Incident
)
from app.database.db import DATABASE_PATH
from app.detectors.threat_analyzer import get_event_counts

from app.detectors.detection_engine import (
    calculate_threat_score,
    threat_level
)

from app.detectors.process_monitor import monitor_processes

from app.reports.incident_response import create_incident
from app.reports.report_generator import (
    generate_json_report,
    generate_csv_report
)


# ==================================================
# CONFIGURATION
# ==================================================

config = load_config()

logger = get_logger("system")
event_logger = get_logger("events")
alert_logger = get_logger("alerts")
audit_logger = get_logger("audit")

QUARANTINE_DIR = Path(config["quarantine_dir"])
REPORTS_DIR = Path(config["reports_dir"])

ANALYSIS_WINDOW = config["analysis_window_seconds"]
SIMULATION_MODE = config["simulation_mode"]

WATCH_PATHS = [
    Path(path).resolve()
    for path in config["watch_paths"]
]

# Process metrics are refreshed separately rather than
# scanning every process for every file-system event.
_process_metrics = {
    "cpu_spike": 0.0,
    "unknown_process": 0
}

_process_metrics_lock = threading.Lock()
_process_stop = threading.Event()
_observer = None
_process_thread = None
_monitor_lock = threading.Lock()

# ==================================================
# PATH EXCLUSION
# ==================================================

def is_ignored_path(file_path):
    path = Path(file_path).resolve()

    ignored_directories = [
        QUARANTINE_DIR.resolve(),
        REPORTS_DIR.resolve(),
        Path(config["logs_dir"]).resolve(),
    ]

    # Ignore quarantine, reports, and logs.
    for directory in ignored_directories:
        try:
            path.relative_to(directory)
            return True
        except ValueError:
            pass

    # Ignore only the database and its temporary SQLite files.
    database_file = DATABASE_PATH.resolve()

    if path == database_file:
        return True

    if path.name in {
        database_file.name + "-wal",
        database_file.name + "-shm",
    }:
        return True

    return False


# ==================================================
# QUARANTINE FILE
# ==================================================

def quarantine_file(file_path):
    """
    Copy suspicious evidence into quarantine.
    Never move or delete the original file.
    """

    source = Path(file_path)

    try:

        if not source.exists() or not source.is_file():
            logger.warning(
                f"Quarantine skipped: file unavailable: {source}"
            )
            return False

        if source.is_symlink():
            logger.warning(
                f"Quarantine skipped: symbolic link: {source}"
            )
            return False

        QUARANTINE_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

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

        if not destination.exists():
            return False

        audit_logger.warning(
            f"Evidence copied to quarantine: {destination}"
        )

        return True

    except (OSError, PermissionError) as error:

        logger.exception(
            f"Quarantine failed for {source}: {error}"
        )

        return False


# ==================================================
# SAVE FILE EVENT
# ==================================================

def save_event(mode, event):
    """
    Save file-system event information to SQLite.
    """

    db = SessionLocal()

    try:

        source_path = Path(event.src_path)

        old_path = None
        new_path = None

        if mode == "RENAME":

            old_path = str(source_path)
            new_path = str(Path(event.dest_path))

            file_path = new_path

        else:

            file_path = str(source_path)

        target_path = Path(file_path)

        entropy_value = 0.0
        file_size = None

        # Calculate entropy for accessible files.
        if target_path.exists() and target_path.is_file():

            try:

                entropy_value = file_entropy(
                    str(target_path)
                )

                file_size = target_path.stat().st_size

            except OSError as error:

                logger.warning(
                    f"File metadata unavailable: {error}"
                )

        file_event = FileEvent(
            event_type=mode,
            file_path=str(file_path),
            old_path=old_path,
            new_path=new_path,
            file_extension=target_path.suffix.lower(),
            file_size=file_size,
            entropy=entropy_value,
            timestamp=datetime.now().isoformat()
        )

        db.add(file_event)
        db.commit()

        event_logger.info(
            f"{mode}: {file_path} | Entropy={entropy_value}"
        )

        return file_event.id

    except Exception as error:

        db.rollback()

        logger.exception(
            f"File event saving failed: {error}"
        )

        return None

    finally:
        db.close()


# ==================================================
# PROCESS MONITORING BACKGROUND LOOP
# ==================================================

def process_monitor_loop(interval=10):
    """
    Periodically collect process snapshots.
    """

    global _process_metrics

    while not _process_stop.is_set():

        try:

            metrics = monitor_processes()

            with _process_metrics_lock:
                _process_metrics = metrics

        except Exception as error:

            logger.exception(
                f"Process monitoring cycle failed: {error}"
            )

        _process_stop.wait(interval)


def get_cached_process_metrics():

    with _process_metrics_lock:
        return _process_metrics.copy()


# ==================================================
# CHECK OPEN CRITICAL INCIDENT
# ==================================================

def critical_incident_exists():

    db = SessionLocal()

    try:

        return (
            db.query(Incident)
            .filter(
                Incident.level == "CRITICAL",
                Incident.status == "OPEN"
            )
            .first()
            is not None
        )

    except Exception as error:

        logger.exception(
            f"Incident status check failed: {error}"
        )

        return False

    finally:
        db.close()


# ==================================================
# GET RECENT EVIDENCE
# ==================================================

def get_recent_evidence(limit=10):

    db = SessionLocal()

    try:

        cutoff = (
            datetime.now().timestamp()
            - ANALYSIS_WINDOW
        )

        recent_events = (
            db.query(FileEvent)
            .order_by(FileEvent.id.desc())
            .limit(100)
            .all()
        )

        evidence = []

        for item in recent_events:

            try:
                event_time = datetime.fromisoformat(
                    item.timestamp
                ).timestamp()

            except (ValueError, TypeError):
                continue

            if event_time < cutoff:
                continue

            if item.event_type not in (
                "CREATE", "MODIFY", "RENAME"
            ):
                continue

            path = item.file_path

            if path and path not in evidence:
                evidence.append(path)

            if len(evidence) >= limit:
                break

        return evidence

    finally:
        db.close()


# ==================================================
# SAVE THREAT SCORE
# ==================================================

def save_threat_score(
    score,
    level,
    modifications,
    renames,
    entropy_value,
    process_metrics
):

    db = SessionLocal()

    try:

        score_record = ThreatScore(
            score=score,
            level=level,
            modifications=modifications,
            renames=renames,
            entropy=entropy_value,
            cpu_spike=process_metrics["cpu_spike"],
            unknown_process=process_metrics["unknown_process"],
            signals=json.dumps({
                "modifications": modifications,
                "renames": renames,
                "entropy": entropy_value,
                "cpu_spike": process_metrics["cpu_spike"],
                "unknown_process": process_metrics["unknown_process"]
            }),
            timestamp=datetime.now().isoformat()
        )

        db.add(score_record)
        db.commit()

        return score_record.id

    except Exception as error:

        db.rollback()

        logger.exception(
            f"Threat score saving failed: {error}"
        )

        return None

    finally:
        db.close()


# ==================================================
# CREATE CRITICAL INCIDENT
# ==================================================

def create_critical_incident(
    score,
    level,
    modifications,
    renames,
    entropy_value,
    process_metrics
):
    """
    Create one open critical incident.
    Copy available evidence without modifying originals.
    """

    if critical_incident_exists():

        alert_logger.warning(
            "An open critical incident already exists."
        )

        return

    evidence_files = get_recent_evidence()

    quarantined_files = []

    for file_path in evidence_files:

        if quarantine_file(file_path):
            quarantined_files.append(file_path)

    # Create incident details using existing response module.
    try:

        incident_details = create_incident(
            score,
            level,
            modifications,
            renames
        )

        if not incident_details:

            logger.error(
                "Incident response module returned no incident."
            )

            return

    except Exception as error:

        logger.exception(
            f"Incident details creation failed: {error}"
        )

        return

    db = SessionLocal()

    try:

        incident_record = Incident(
            timestamp=datetime.now().isoformat(),
            level=level,
            score=score,
            modifications=modifications,
            renames=renames,
            description=(
                "Potential ransomware-like file activity detected. "
                "System is operating in simulation mode."
            ),
            evidence_files=json.dumps(quarantined_files),
            suspect_process_id=None,
            status="OPEN"
        )

        db.add(incident_record)
        db.flush()

        alert_record = Alert(
            timestamp=datetime.now().isoformat(),
            level=level,
            score=score,
            message=(
                "Potential ransomware activity detected. "
                f"CPU spike={process_metrics['cpu_spike']}%, "
                f"unknown processes={process_metrics['unknown_process']}."
            ),
            status="OPEN",
            incident_id=incident_record.id
        )

        db.add(alert_record)
        db.commit()

        logger.warning(
            f"Critical incident saved: ID={incident_record.id}"
        )

    except Exception as error:

        db.rollback()

        logger.exception(
            f"Incident database saving failed: {error}"
        )

        return

    finally:
        db.close()

    # Generate reports.
    try:

        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        generate_json_report(incident_details)
        generate_csv_report(incident_details)

        logger.info(
            "Incident JSON and CSV reports generated."
        )

    except Exception as error:

        logger.exception(
            f"Incident report generation failed: {error}"
        )

    alert_logger.critical(
        f"CRITICAL INCIDENT DETECTED. Score={score}"
    )

    audit_logger.warning(
        "Incident creation and evidence collection completed."
    )


# ==================================================
# THREAT ANALYSIS
# ==================================================

def analyze_threat():

    try:

        # Get recent file activity.
        modifications, renames = get_event_counts()

        # Get latest stored file entropy.
        db = SessionLocal()

        try:

            latest_event = (
                db.query(FileEvent)
                .order_by(FileEvent.id.desc())
                .first()
            )

            entropy_value = (
                latest_event.entropy or 0.0
                if latest_event
                else 0.0
            )

        finally:
            db.close()

        # Get cached process metrics.
        process_metrics = get_cached_process_metrics()

        # Calculate the combined threat score.
        score = calculate_threat_score(
            modifications=modifications,
            renames=renames,
            entropy=entropy_value,
            cpu_spike=process_metrics["cpu_spike"],
            unknown_process=process_metrics["unknown_process"]
        )

        level = threat_level(score)

        logger.info(
            f"Threat analysis: "
            f"Modifications={modifications}, "
            f"Renames={renames}, "
            f"Entropy={entropy_value}, "
            f"CPU={process_metrics['cpu_spike']}, "
            f"Unknown={process_metrics['unknown_process']}, "
            f"Score={score}, Level={level}"
        )

        # Save every analysis result.
        save_threat_score(
            score,
            level,
            modifications,
            renames,
            entropy_value,
            process_metrics
        )

        # Create an incident only for critical activity.
        if level == "CRITICAL":

            alert_logger.warning(
                "Critical threat level detected."
            )

            create_critical_incident(
                score,
                level,
                modifications,
                renames,
                entropy_value,
                process_metrics
            )

        return {
            "score": score,
            "level": level,
            "modifications": modifications,
            "renames": renames,
            "entropy": entropy_value,
            "cpu_spike": process_metrics["cpu_spike"],
            "unknown_process": process_metrics["unknown_process"]
        }

    except Exception as error:

        logger.exception(
            f"Threat analysis failed: {error}"
        )

        return None


# ==================================================
# FILE MONITOR EVENT HANDLER
# ==================================================

class FileMonitor(FileSystemEventHandler):

    def process_event(self, mode, event):

        if event.is_directory:
            return

        if is_ignored_path(event.src_path):
            return

        if mode == "RENAME" and is_ignored_path(event.dest_path):
            return

        event_id = save_event(mode, event)

        if event_id is None:
            return

        event_logger.info(
            f"[{mode}] {event.src_path}"
        )

        analyze_threat()

    def on_created(self, event):
        self.process_event("CREATE", event)

    def on_modified(self, event):
        self.process_event("MODIFY", event)

    def on_deleted(self, event):
        self.process_event("DELETE", event)

    def on_moved(self, event):
        self.process_event("RENAME", event)


# ==================================================
# START FILE MONITOR
# ==================================================


def start_monitor(path):
    global _observer, _process_thread

    monitor_path = Path(path).resolve()

    if not monitor_path.exists():
        raise FileNotFoundError(
            f"Monitoring directory does not exist: {monitor_path}"
        )

    if not monitor_path.is_dir():
        raise NotADirectoryError(
            f"Monitoring path is not a directory: {monitor_path}"
        )

    if is_ignored_path(monitor_path):
        raise ValueError(
            "The selected monitoring directory is an internal "
            "RDRS directory. Choose data/sandbox instead."
        )

    with _monitor_lock:

        # Prevent duplicate monitoring.
        if _observer is not None and _observer.is_alive():
            logger.info("RDRS monitoring is already running.")
            return

        _process_stop.clear()

        _process_thread = threading.Thread(
            target=process_monitor_loop,
            daemon=True,
            name="RDRS-Process-Monitor"
        )

        _process_thread.start()

        _observer = Observer()

        _observer.schedule(
            FileMonitor(),
            str(monitor_path),
            recursive=True
        )

        _observer.start()

        logger.info(
            f"RDRS file monitoring started: {monitor_path}"
        )

        logger.info(
            f"Simulation mode: {SIMULATION_MODE}"
        )


def stop_monitor():
    global _observer, _process_thread

    with _monitor_lock:

        if _observer is not None:
            _observer.stop()
            _observer.join(timeout=5)
            _observer = None

        _process_stop.set()

        if _process_thread is not None:
            _process_thread.join(timeout=5)
            _process_thread = None

        logger.info("RDRS monitoring stopped.")
def get_monitor_status():
    observer_running = (
        _observer is not None and _observer.is_alive()
    )

    process_running = (
        _process_thread is not None
        and _process_thread.is_alive()
    )

    return {
        "file_monitor_running": observer_running,
        "process_monitor_running": process_running
    }