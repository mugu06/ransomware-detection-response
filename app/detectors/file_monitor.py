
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
from app.detectors.threat_analyzer import (
    get_event_counts,
    get_average_file_entropy
)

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
_process_monitor_healthy = False

_process_stop = threading.Event()

_observer = None
_process_thread = None
_analysis_thread = None
_monitor_lock = threading.Lock()
# Shared heartbeat file: visible to both Python processes.
MONITOR_STATUS_FILE = Path(config["logs_dir"]) / "monitor_status.json"


def write_monitor_heartbeat():
    """
    Record independent file and process monitoring health.
    """
    try:
        MONITOR_STATUS_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        file_monitor_running = (
            _observer is not None
            and _observer.is_alive()
        )

        with _process_metrics_lock:
            process_monitor_healthy = (
                _process_monitor_healthy
            )

        process_monitor_running = (
            _process_thread is not None
            and _process_thread.is_alive()
            and process_monitor_healthy
        )

        status = {
            "running": (
                file_monitor_running
                or process_monitor_running
            ),
            "file_monitor_running": file_monitor_running,
            "process_monitor_running": process_monitor_running,
            "pid": __import__("os").getpid(),
            "last_heartbeat": time.time()
        }

        temporary_file = MONITOR_STATUS_FILE.with_suffix(".tmp")

        temporary_file.write_text(
            json.dumps(status),
            encoding="utf-8"
        )

        temporary_file.replace(MONITOR_STATUS_FILE)

    except OSError as error:
        logger.error(
            f"Could not update monitor heartbeat: {error}"
        )
        
        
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

    Safety:
    - Only works when simulation mode is enabled.
    - Never moves or deletes original files.
    - Returns the destination path after a successful copy.
    """

    if SIMULATION_MODE is not True:
        logger.warning(
            "Quarantine blocked: simulation mode is disabled."
        )
        return None

    source = Path(file_path)

    try:

        if not source.exists() or not source.is_file():
            logger.warning(
                f"Quarantine skipped: file unavailable: {source}"
            )
            return None

        if source.is_symlink():
            logger.warning(
                f"Quarantine skipped: symbolic link: {source}"
            )
            return None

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
            logger.error(
                f"Quarantine copy verification failed: {destination}"
            )
            return None

        audit_logger.warning(
            f"Evidence copied to quarantine: {destination}"
        )

        return str(destination)

    except OSError as error:

        logger.exception(
            f"Quarantine failed for {source}: {error}"
        )

        return None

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
    Periodically collect process snapshots and update
    process-monitor health and the shared heartbeat.
    """
    global _process_metrics, _process_monitor_healthy

    while not _process_stop.is_set():

        try:
            metrics = monitor_processes()

            with _process_metrics_lock:
                _process_metrics = metrics
                _process_monitor_healthy = True

        except Exception as error:
            with _process_metrics_lock:
                _process_monitor_healthy = False

            logger.exception(
                f"Process monitoring cycle failed: {error}"
            )

        # Update heartbeat even if process collection fails.
        write_monitor_heartbeat()

        _process_stop.wait(interval)
        
        
def get_cached_process_metrics():

    with _process_metrics_lock:
        return _process_metrics.copy()
    
# ==================================================
# PERIODIC THREAT ANALYSIS LOOP
# ==================================================

def threat_analysis_loop(interval=10):
    """
    Periodically calculate and save threat scores,
    even when no file events occur.
    """

    while not _process_stop.is_set():

        # Wait for the first process-monitoring cycle.
        if _process_stop.wait(interval):
            break

        try:
            analyze_threat()

        except Exception as error:
            logger.exception(
                f"Periodic threat analysis failed: {error}"
            )

# ==================================================
# CHECK OPEN CRITICAL INCIDENT
# ==================================================


def critical_incident_exists():
    """
    Check whether an open critical incident exists.

    Fail safely: if the database check fails, do not
    create another incident.
    """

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

        # Fail closed: prevent incident creation when
        # the existing incident status cannot be checked.
        return True

    finally:
        db.close()

# ==================================================
# GET RECENT EVIDENCE
# ==================================================


def get_recent_evidence(limit=10):
    """
    Collect existing files associated with recent
    CREATE, MODIFY, and RENAME events.

    Only files inside the configured monitoring paths
    are considered. Original files are never modified.
    """

    db = SessionLocal()

    try:

        cutoff = (
            datetime.now().timestamp()
            - ANALYSIS_WINDOW
        )

        recent_events = (
            db.query(FileEvent)
            .filter(
                FileEvent.event_type.in_(
                    ["CREATE", "MODIFY", "RENAME"]
                )
            )
            .order_by(FileEvent.id.desc())
            .limit(100)
            .all()
        )

        evidence = []
        seen_paths = set()

        for item in recent_events:

            try:
                event_time = datetime.fromisoformat(
                    item.timestamp
                ).timestamp()

            except (ValueError, TypeError):
                continue

            if event_time < cutoff:
                continue

            path = item.file_path

            if not path:
                continue

            source = Path(path)

            try:
               # Reject symbolic links before resolving the path.
                if source.is_symlink():
                    continue

                resolved_source = source.resolve(strict=True)

                # Only collect files from monitored directories.
                if not any(
                    resolved_source.is_relative_to(watch_path)
                    for watch_path in WATCH_PATHS
                ):
                    continue

                if not resolved_source.exists():
                    continue

                if not resolved_source.is_file():
                    continue

                if resolved_source.is_symlink():
                    continue

                if is_ignored_path(resolved_source):
                    continue

                normalized_path = str(
                    resolved_source
                ).casefold()

                if normalized_path in seen_paths:
                    continue

                seen_paths.add(normalized_path)
                evidence.append(str(resolved_source))

                if len(evidence) >= limit:
                    break

            except (OSError, ValueError):
                continue

        logger.info(
            f"Recent evidence collected: {len(evidence)} files."
        )

        return evidence

    except Exception as error:

        logger.exception(
            f"Evidence collection failed: {error}"
        )

        return []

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


def create_standalone_critical_alert(
    score,
    entropy_value,
    process_metrics
):
    """
    Save a standalone CRITICAL alert.

    Prevent duplicate alerts within the configured
    analysis window while allowing later detections.
    """

    db = SessionLocal()

    try:
        existing_alerts = (
            db.query(Alert)
            .filter(
                Alert.level == "CRITICAL",
                Alert.status == "OPEN",
                Alert.incident_id.is_(None)
            )
            .order_by(Alert.id.desc())
            .all()
        )

        now = datetime.now()

        for existing_alert in existing_alerts:
            try:
                alert_time = datetime.fromisoformat(
                    existing_alert.timestamp
                )

                age_seconds = (
                    now - alert_time
                ).total_seconds()

            except (ValueError, TypeError):
                alert_logger.warning(
                    "Could not parse existing alert timestamp. "
                    "Preventing a possible duplicate."
                )
                return existing_alert.id

            if 0 <= age_seconds < ANALYSIS_WINDOW:
                alert_logger.info(
                    "A standalone CRITICAL alert already exists "
                    "within the analysis window."
                )
                return existing_alert.id

        alert_record = Alert(
            timestamp=now.isoformat(),
            level="CRITICAL",
            score=score,
            message=(
                "Potential ransomware-like file activity detected. "
                f"Entropy={entropy_value}, "
                f"CPU spike={process_metrics['cpu_spike']}%, "
                f"unknown processes={process_metrics['unknown_process']}."
            ),
            status="OPEN",
            incident_id=None
        )

        db.add(alert_record)
        db.commit()

        alert_logger.critical(
            f"Standalone CRITICAL alert saved. "
            f"Alert ID={alert_record.id}"
        )

        return alert_record.id

    except Exception as error:
        db.rollback()
        logger.exception(
            f"Standalone critical alert saving failed: {error}"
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
    Create one consistent critical incident.

    Evidence is copied only. Original files are preserved.
    """
    if critical_incident_exists():
        alert_logger.warning(
            "An open critical incident already exists. "
            "Saving a standalone security alert instead."
        )

        create_standalone_critical_alert(
            score,
            entropy_value,
            process_metrics
        )

        return None
    if SIMULATION_MODE is not True:
        logger.warning(
            "Incident evidence collection blocked: "
            "simulation mode is disabled."
        )
        return None

    # 1. Collect and copy evidence.
    evidence_files = get_recent_evidence()
    quarantined_files = []

    for file_path in evidence_files:

        quarantine_path = quarantine_file(file_path)

        if quarantine_path:
            quarantined_files.append(quarantine_path)

    # Do not create an incident without verified evidence.
    if not quarantined_files:

        logger.error(
            "Critical incident creation stopped: "
            "no evidence files were successfully quarantined."
        )

        return None

    # 2. Create incident details.
    try:
        incident_details = create_incident(
            score=score,
            level=level,
            modifications=modifications,
            renames=renames,
            evidence_files=quarantined_files,
            process_metrics=process_metrics
        )

        if not incident_details:
            logger.error(
                "Incident response module returned no incident."
            )
            return None

        incident_details["entropy"] = float(entropy_value)

    except Exception as error:
        logger.exception(
            f"Incident details creation failed: {error}"
        )
        return None

    # 3. Save incident and alert together.
    db = SessionLocal()

    try:
        incident_record = Incident(
            timestamp=incident_details["timestamp"],
            level=incident_details["level"],
            score=incident_details["score"],
            modifications=incident_details["modifications"],
            renames=incident_details["renames"],
            description=incident_details["description"],
            evidence_files=json.dumps(
                incident_details["evidence_files"],
                ensure_ascii=False
            ),
            suspect_process_id=None,
            status=incident_details["status"]
        )

        db.add(incident_record)
        db.flush()

        database_incident_id = incident_record.id

        alert_record = Alert(
            timestamp=incident_details["timestamp"],
            level=incident_details["level"],
            score=incident_details["score"],
            message=(
                "Potential ransomware-like file activity detected. "
                f"Entropy={entropy_value}, "
                f"CPU spike={process_metrics['cpu_spike']}%, "
                f"unknown processes={process_metrics['unknown_process']}."
            ),
            status="OPEN",
            incident_id=database_incident_id
        )

        db.add(alert_record)
        db.commit()

        logger.warning(
            f"Critical incident saved: "
            f"Database ID={database_incident_id}, "
            f"Report UUID={incident_details['incident_id']}"
        )

    except Exception as error:
        db.rollback()
        logger.exception(
            f"Incident database saving failed: {error}"
        )
        return None

    finally:
        db.close()

    # 4. Generate JSON and CSV reports.
    try:
        REPORTS_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        json_path = generate_json_report(incident_details)
        csv_path = generate_csv_report(incident_details)

        logger.info(
            f"Incident JSON report generated: {json_path}"
        )
        logger.info(
            f"Incident CSV report generated: {csv_path}"
        )

    except Exception as error:
        logger.exception(
            f"Incident report generation failed: {error}"
        )

    # 5. Record audit logs.
    alert_logger.critical(
        f"CRITICAL INCIDENT DETECTED. Score={score}"
    )

    audit_logger.warning(
        "Incident creation and evidence collection completed."
    )

    return incident_details


# ==================================================
# THREAT ANALYSIS
# ==================================================


def analyze_threat():

    try:

        # Get recent file activity within the analysis window.
        modifications, renames = get_event_counts()

        # Calculate average entropy of recently modified/renamed files.
        entropy_value = get_average_file_entropy()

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
            f"Average Entropy={entropy_value}, "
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
    global _observer, _process_thread, _analysis_thread
    global _process_monitor_healthy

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

        if (
            (_observer is not None and _observer.is_alive())
            or (_process_thread is not None and _process_thread.is_alive())
            or (_analysis_thread is not None and _analysis_thread.is_alive())
        ):
            logger.info("RDRS monitoring is already running.")
            return

        _process_stop.clear()

        with _process_metrics_lock:
            _process_monitor_healthy = False

        try:
            _observer = Observer()

            _observer.schedule(
                FileMonitor(),
                str(monitor_path),
                recursive=True
            )

            _observer.start()

            _process_thread = threading.Thread(
                target=process_monitor_loop,
                daemon=True,
                name="RDRS-Process-Monitor"
            )

            _process_thread.start()

            # Start periodic threat analysis.
            _analysis_thread = threading.Thread(
                target=threat_analysis_loop,
                daemon=True,
                name="RDRS-Threat-Analysis"
            )

            _analysis_thread.start()

            logger.info(
                "Periodic threat analysis thread started."
            )

            write_monitor_heartbeat()

            logger.info(
                f"RDRS file monitoring started: {monitor_path}"
            )

            logger.info(
                f"Simulation mode: {SIMULATION_MODE}"
            )

        except Exception:
            _process_stop.set()

            if _observer is not None and _observer.is_alive():
                _observer.stop()
                _observer.join(timeout=5)

            if (
                _process_thread is not None
                and _process_thread.is_alive()
            ):
                _process_thread.join(timeout=5)

            # Clean up periodic analysis thread.
            if (
                _analysis_thread is not None
                and _analysis_thread.is_alive()
            ):
                _analysis_thread.join(timeout=5)

            observer_stopped = (
                _observer is None or not _observer.is_alive()
            )

            process_thread_stopped = (
                _process_thread is None
                or not _process_thread.is_alive()
            )

            analysis_thread_stopped = (
                _analysis_thread is None
                or not _analysis_thread.is_alive()
            )

            if observer_stopped:
                _observer = None

            if process_thread_stopped:
                _process_thread = None

            if analysis_thread_stopped:
                _analysis_thread = None

            if (
                observer_stopped
                and process_thread_stopped
                and analysis_thread_stopped
            ):
                try:
                    MONITOR_STATUS_FILE.unlink(missing_ok=True)

                except OSError as error:
                    logger.warning(
                        f"Could not remove monitor heartbeat: {error}"
                    )

            else:
                logger.warning(
                    "Startup rollback is incomplete. "
                    "Heartbeat file preserved."
                )

            raise

     
        

def stop_monitor():
    global _observer, _process_thread, _analysis_thread

    with _monitor_lock:

        # Stop the file-monitoring observer.
        if _observer is not None:

            if _observer.is_alive():
                _observer.stop()
                _observer.join(timeout=5)

            if _observer.is_alive():
                logger.warning(
                    "File observer did not stop within 5 seconds."
                )
            else:
                _observer = None

        # Signal both background monitoring threads to stop.
        _process_stop.set()

        # Stop the process-monitoring thread.
        if _process_thread is not None:

            if _process_thread.is_alive():
                _process_thread.join(timeout=5)

            if _process_thread.is_alive():
                logger.warning(
                    "Process-monitoring thread did not stop "
                    "within 5 seconds."
                )
            else:
                _process_thread = None

        # Stop the periodic threat-analysis thread.
        if _analysis_thread is not None:

            if _analysis_thread.is_alive():
                _analysis_thread.join(timeout=5)

            if _analysis_thread.is_alive():
                logger.warning(
                    "Threat-analysis thread did not stop "
                    "within 5 seconds."
                )
            else:
                _analysis_thread = None

        # Check whether every monitoring component stopped.
        observer_stopped = (
            _observer is None or not _observer.is_alive()
        )

        process_thread_stopped = (
            _process_thread is None
            or not _process_thread.is_alive()
        )

        analysis_thread_stopped = (
            _analysis_thread is None
            or not _analysis_thread.is_alive()
        )

        if (
            observer_stopped
            and process_thread_stopped
            and analysis_thread_stopped
        ):

            try:
                MONITOR_STATUS_FILE.unlink(missing_ok=True)

            except OSError as error:
                logger.warning(
                    f"Could not remove monitor heartbeat: {error}"
                )

            logger.info("RDRS monitoring stopped.")

        else:
            logger.warning(
                "RDRS monitoring shutdown is incomplete. "
                "Heartbeat file preserved."
            )
        
            
def get_monitor_status():
    """
    Read shared heartbeat and report independent monitoring health.
    """
    try:
        if not MONITOR_STATUS_FILE.exists():
            return {
                "file_monitor_running": False,
                "process_monitor_running": False
            }

        status = json.loads(
            MONITOR_STATUS_FILE.read_text(encoding="utf-8")
        )

        heartbeat_age = time.time() - float(
            status["last_heartbeat"]
        )

        heartbeat_fresh = 0 <= heartbeat_age <= 30

        return {
            "file_monitor_running": (
                status.get("file_monitor_running") is True
                and heartbeat_fresh
            ),
            "process_monitor_running": (
                status.get("process_monitor_running") is True
                and heartbeat_fresh
            )
        }

    except (OSError, ValueError, KeyError, TypeError):
        return {
            "file_monitor_running": False,
            "process_monitor_running": False
        }
        
        