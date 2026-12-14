from pathlib import Path
from typing import Optional, Dict

import yaml

from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from app.database.models import Incident
from app.core.config import load_config, CONFIG_PATH, BASE_DIR
from app.database.db import SessionLocal, init_db
from app.database.models import (
    FileEvent,
    ThreatScore,
    Alert
)

from app.detectors.threat_analyzer import get_event_counts
from app.detectors.detection_engine import (
    calculate_threat_score,
    threat_level
)

from app.detectors.file_monitor import (
    analyze_threat,
    get_cached_process_metrics,
    start_monitor,
    stop_monitor,
    get_monitor_status
)



@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()

    config = load_config()
    watch_paths = config.get("watch_paths", [])

    if not watch_paths:
        raise RuntimeError("No monitoring paths configured.")

    if len(watch_paths) != 1:
        raise RuntimeError(
            "This monitor currently supports one watch path. "
            "Configure only data/sandbox."
        )

    start_monitor(watch_paths[0])

    try:
        yield
    finally:
        stop_monitor()
from fastapi.staticfiles import StaticFiles
from pathlib import Path
app = FastAPI(
    title="Ransomware Detection and Response System",
    version="1.0.0",
    lifespan=lifespan
)

DASHBOARD_DIR = BASE_DIR / "app" / "static"

app.mount(
    "/static",
    StaticFiles(directory=str(DASHBOARD_DIR)),
    name="static"
)
# ==================================================
# DASHBOARD HOME
# ==================================================

@app.get("/")
def dashboard():
    dashboard_file = BASE_DIR / "app" / "dashboard" / "index.html"

    if not dashboard_file.exists():
        raise HTTPException(
            status_code=404,
            detail="Dashboard file not found."
        )

    return FileResponse(dashboard_file)


# ==================================================
# HEALTH
# ==================================================

@app.get("/health")
def health():
    monitor_status = get_monitor_status()

    return {
        "status": "healthy",
        "application": "RDRS",
        **monitor_status
    }

# ==================================================
# CURRENT STATUS
# ==================================================

@app.get("/status")
def status():

    modifications, renames = get_event_counts()

    db = SessionLocal()

    try:
        latest_score = (
            db.query(ThreatScore)
            .order_by(ThreatScore.id.desc())
            .first()
        )

        latest_event = (
            db.query(FileEvent)
            .order_by(FileEvent.id.desc())
            .first()
        )

        if latest_score:
            score = latest_score.score
            level = latest_score.level
            entropy_value = latest_score.entropy or 0.0
            cpu_spike = latest_score.cpu_spike or 0.0
            unknown_process = latest_score.unknown_process or 0

        else:
            entropy_value = (
                latest_event.entropy or 0.0
                if latest_event else 0.0
            )

            process_metrics = get_cached_process_metrics()

            cpu_spike = process_metrics["cpu_spike"]
            unknown_process = process_metrics["unknown_process"]

            score = calculate_threat_score(
                modifications=modifications,
                renames=renames,
                entropy=entropy_value,
                cpu_spike=cpu_spike,
                unknown_process=unknown_process
            )

            level = threat_level(score)

        return {
            "threat_level": level,
            "score": score,
            "modifications": modifications,
            "renames": renames,
            "entropy": entropy_value,
            "cpu_spike": cpu_spike,
            "unknown_process": unknown_process
        }

    finally:
        db.close()


# ==================================================
# FILE EVENTS
# ==================================================

@app.get("/events")
def events(limit: int = 50):

    limit = max(1, min(limit, 200))

    db = SessionLocal()

    try:
        records = (
            db.query(FileEvent)
            .order_by(FileEvent.id.desc())
            .limit(limit)
            .all()
        )

        return {
            "events": [
                {
                    "id": item.id,
                    "event_type": item.event_type,
                    "file_path": item.file_path,
                    "old_path": item.old_path,
                    "new_path": item.new_path,
                    "entropy": item.entropy,
                    "file_size": item.file_size,
                    "timestamp": item.timestamp
                }
                for item in records
            ]
        }

    finally:
        db.close()


# ==================================================
# ALERTS
# ==================================================

@app.get("/alerts")
def alerts(limit: int = 50):

    limit = max(1, min(limit, 200))

    db = SessionLocal()

    try:
        records = (
            db.query(Alert)
            .order_by(Alert.id.desc())
            .limit(limit)
            .all()
        )

        return {
            "alerts": [
                {
                    "id": item.id,
                    "timestamp": item.timestamp,
                    "level": item.level,
                    "score": item.score,
                    "message": item.message,
                    "status": item.status,
                    "incident_id": item.incident_id
                }
                for item in records
            ]
        }

    finally:
        db.close()


# ==================================================
# THREAT SCORE HISTORY
# ==================================================

@app.get("/scores")
def scores(limit: int = 50):

    limit = max(1, min(limit, 200))

    db = SessionLocal()

    try:
        records = (
            db.query(ThreatScore)
            .order_by(ThreatScore.id.desc())
            .limit(limit)
            .all()
        )

        return {
            "scores": [
                {
                    "id": item.id,
                    "score": item.score,
                    "level": item.level,
                    "timestamp": item.timestamp
                }
                for item in records
            ]
        }

    finally:
        db.close()


# ==================================================
# REPORTS
# ==================================================

@app.get("/reports")
def reports():

    config = load_config()
    reports_dir = Path(config["reports_dir"])

    if not reports_dir.exists():
        return {"reports": []}

    report_files = []

    for file_path in sorted(
        reports_dir.iterdir(),
        key=lambda item: item.stat().st_mtime,
        reverse=True
    ):
        if file_path.is_file() and file_path.suffix.lower() in (
            ".json", ".csv"
        ):
            report_files.append({
                "name": file_path.name,
                "format": file_path.suffix.lower().replace(".", ""),
                "size_bytes": file_path.stat().st_size
            })

    return {"reports": report_files}


# ==================================================
# MANUAL SCAN
# ==================================================

@app.post("/scan")
def scan():

    result = analyze_threat()

    if result is None:
        raise HTTPException(
            status_code=500,
            detail="Threat analysis failed. Check the RDRS logs."
        )

    return {
        "message": "Threat analysis completed.",
        "result": result
    }


# ==================================================
# SETTINGS
# ==================================================

class SettingsUpdate(BaseModel):
    analysis_window_seconds: Optional[int] = Field(
        default=None,
        ge=10,
        le=3600
    )

    thresholds: Optional[Dict[str, float]] = None

    simulation_mode: Optional[bool] = None


@app.get("/settings")
def get_settings():

    config = load_config()

    return {
        "analysis_window_seconds": config["analysis_window_seconds"],
        "thresholds": config["thresholds"],
        "simulation_mode": config["simulation_mode"],
        "watch_paths": config["watch_paths"]
    }


@app.post("/settings")
def update_settings(settings: SettingsUpdate):

    if settings.simulation_mode is False:
        raise HTTPException(
            status_code=400,
            detail="Simulation mode cannot be disabled."
        )

    allowed_thresholds = {
        "modifications",
        "renames",
        "entropy",
        "cpu_percent",
        "unknown_process"
    }

    if settings.thresholds is not None:
        invalid = (
            set(settings.thresholds.keys())
            - allowed_thresholds
        )

        if invalid:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported thresholds: {sorted(invalid)}"
            )

        if any(value < 0 for value in settings.thresholds.values()):
            raise HTTPException(
                status_code=400,
                detail="Threshold values cannot be negative."
            )

    try:
        with CONFIG_PATH.open("r", encoding="utf-8") as file:
            raw_config = yaml.safe_load(file) or {}

        if settings.analysis_window_seconds is not None:
            raw_config["analysis_window_seconds"] = (
                settings.analysis_window_seconds
            )

        if settings.thresholds is not None:
            raw_config.setdefault("thresholds", {}).update(
                settings.thresholds
            )

        # Simulation mode is always kept enabled.
        raw_config["simulation_mode"] = True

        with CONFIG_PATH.open("w", encoding="utf-8") as file:
            yaml.safe_dump(
                raw_config,
                file,
                sort_keys=False
            )

        return {
            "message": "Settings updated.",
            "settings": get_settings()
        }

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail=f"Could not save settings: {error}"
        )

@app.get("/incidents")
def incidents(limit: int = 50):

    limit = max(1, min(limit, 200))

    db = SessionLocal()

    try:
        records = (
            db.query(Incident)
            .order_by(Incident.id.desc())
            .limit(limit)
            .all()
        )

        return {
            "incidents": [
                {
                    "id": item.id,
                    "timestamp": item.timestamp,
                    "level": item.level,
                    "score": item.score,
                    "description": item.description,
                    "status": item.status,
                    "evidence_files": item.evidence_files
                }
                for item in records
            ]
        }

    finally:
        db.close()

# ==================================================
# DOWNLOAD REPORTS
# ==================================================

@app.get("/reports/download/{filename}")
def download_report(filename: str):

    config = load_config()
    reports_dir = Path(config["reports_dir"]).resolve()

    # Prevent directory traversal and restrict file types.
    if Path(filename).name != filename:
        raise HTTPException(
            status_code=400,
            detail="Invalid filename."
        )

    if Path(filename).suffix.lower() not in (".json", ".csv"):
        raise HTTPException(
            status_code=400,
            detail="Only JSON and CSV reports are allowed."
        )

    report_path = (reports_dir / filename).resolve()

    if report_path.parent != reports_dir:
        raise HTTPException(
            status_code=400,
            detail="Invalid report path."
        )

    if not report_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Report not found."
        )

    return FileResponse(
        path=report_path,
        filename=report_path.name
    )
