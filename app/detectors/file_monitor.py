from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time
from app.database.db import SessionLocal
from app.database.models import FileEvent
from app.core.logger import get_logger
from datetime import datetime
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
import shutil
from pathlib import Path

"""_summary_
"""
logger = get_logger()
def quarantine_file(file_path):

    quarantine_dir = Path(
        "data/quarantine"
    )

    quarantine_dir.mkdir(
        exist_ok=True
    )

    source = Path(file_path)

    if source.exists():

        destination = (
            quarantine_dir /
            source.name
        )

        shutil.copy2(
            source,
            destination
        )

        logger.warning(
            f"Quarantined: {source}"
        )
def save_event(mode,event):

    db = SessionLocal()
    entropy_value = 0

    if mode == "MODIFY":
        entropy_value = file_entropy(event.src_path)

    if mode == "RENAME":
        file_path = event.dest_path
    else:
        file_path = event.src_path

    file_event = FileEvent(
        event_type=mode,
        file_path=file_path,
        timestamp=datetime.now().isoformat(),
        entropy=entropy_value
    )

    try:
        db.add(file_event)
        db.commit()

    except Exception as e:
        logger.error(e)

    finally:
        db.close()
    
def analyze_threat():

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
            entropy_value = latest_event.entropy or 0

    finally:
        db.close()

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
        f"Score={score} Level={level}"
    )

    if level == "CRITICAL":

        latest_event = (
            db.query(FileEvent)
            .order_by(FileEvent.id.desc())
            .first()
        )

        if latest_event:

            quarantine_file(
                latest_event.file_path
            )

        incident = create_incident(
            score,
            level,
            modify,
            rename
        )

        generate_json_report(
            incident
        )

        generate_csv_report(
            incident
        )

        logger.warning(
            f"CRITICAL INCIDENT: {incident}"
        )  
        
class FileMonitor(FileSystemEventHandler):

    def on_created(self, event):
        if not event.is_directory:
            save_event("CREATE",event)
            analyze_threat()
            logger.info( f"[CREATE] {event.src_path}")   
            
    def on_modified(self, event):

        if not event.is_directory:

            save_event("MODIFY",event)
            analyze_threat()
            logger.info(f"[MODIFY] {event.src_path}")

    def on_deleted(self, event):
        if not event.is_directory:
            save_event("DELETE",event)
            analyze_threat()
            logger.info(f"[DELETE] {event.src_path}")

    def on_moved(self, event):
        if not event.is_directory:
            save_event("RENAME",event)
            analyze_threat()
            logger.info(f"[RENAME] {event.src_path} -> {event.dest_path}")


def start_monitor(path):

    observer = Observer()

    observer.schedule(
        FileMonitor(),
        path,
        recursive=True
    )

    observer.start()

    logger.info(f"Monitoring: {path}")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        observer.stop()

    observer.join()