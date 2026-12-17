from pathlib import Path
from typing import Optional, Dict
from sqlalchemy import or_
import yaml

from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Query
from datetime import datetime
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

class ReportGenerateRequest(BaseModel):
    score_id: int = Field(
        ...,
        ge=1,
        description="ID of the stored threat score"
    )

from app.reports.report_generator import (
    generate_json_report,
    generate_csv_report
)
from app.core.config import load_config, CONFIG_PATH, BASE_DIR
from app.database.db import SessionLocal, init_db
from app.database.models import (
    FileEvent,
    ThreatScore,
    Alert,
    Incident
)

from app.detectors.threat_analyzer import (
    get_event_counts,
    get_average_file_entropy,
    get_process_metrics
)
from app.detectors.detection_engine import (
    calculate_threat_score,
    threat_level
)

from app.detectors.file_monitor import (
    analyze_threat,
    get_monitor_status
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize the shared database.
    init_db()

    # Validate configuration without starting another monitor.
    config = load_config()

    watch_paths = config.get("watch_paths", [])

    if not watch_paths:
        raise RuntimeError("No monitoring paths configured.")

    if len(watch_paths) != 1:
        raise RuntimeError(
            "This monitor currently supports one watch path. "
            "Configure only data/sandbox."
        )

    if not config["simulation_mode"]:
        raise RuntimeError(
            "RDRS requires simulation_mode=true."
        )

    yield        
        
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

    entropy_value = get_average_file_entropy()

    # Read process metrics from shared SQLite database.
    process_metrics = get_process_metrics()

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

# ==================================================
# FILE EVENTS
# ==================================================

@app.get("/events")
def events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    event_type: Optional[str] = None,
    search: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    limit: Optional[int] = None
):
    # Backward compatibility with the previous ?limit=... parameter.
    if limit is not None:
        page_size = max(1, min(limit, 100))

    if start_date and end_date and start_date > end_date:
        raise HTTPException(
            status_code=400,
            detail="Start date must be earlier than or equal to end date."
        )

    db = SessionLocal()

    try:
        query = db.query(FileEvent)

        if event_type and event_type.upper() != "ALL":
            query = query.filter(
                FileEvent.event_type == event_type.upper()
            )

        if search:
            search_term = f"%{search.strip()}%"
            query = query.filter(
                or_(
                    FileEvent.file_path.ilike(search_term),
                    FileEvent.old_path.ilike(search_term),
                    FileEvent.new_path.ilike(search_term)
                )
            )

        if start_date:
            query = query.filter(
                FileEvent.timestamp >= start_date.isoformat()
            )

        if end_date:
            query = query.filter(
                FileEvent.timestamp <= end_date.isoformat()
            )

        total_records = query.count()

        total_pages = max(
            1,
            (total_records + page_size - 1) // page_size
        )

        page = min(page, total_pages)

        records = (
            query
            .order_by(FileEvent.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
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
            ],
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total_records": total_records,
                "total_pages": total_pages
            }
        }

    finally:
        db.close()

# ==================================================
# ALERTS
# ==================================================

@app.get("/alerts")
def alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    level: Optional[str] = None,
    status: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None
):
    db = SessionLocal()

    try:
        query = db.query(Alert)

        # Severity filter
        if level:
            query = query.filter(
                Alert.level == level.upper()
            )

        # Status filter
        if status:
            query = query.filter(
                Alert.status == status.upper()
            )

        # Start date/time filter
        if start_date:
            query = query.filter(
                Alert.timestamp >= start_date.isoformat()
            )

        # End date/time filter
        if end_date:
            query = query.filter(
                Alert.timestamp <= end_date.isoformat()
            )

        total_records = query.count()

        total_pages = max(
            1,
            (total_records + page_size - 1) // page_size
        )

        records = (
            query
            .order_by(Alert.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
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
            ],
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total_records": total_records,
                "total_pages": total_pages
            }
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
def reports(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    format: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None
):
    config = load_config()
    reports_dir = Path(config["reports_dir"])

    if start_date and end_date and start_date > end_date:
        raise HTTPException(
            status_code=400,
            detail="Start date must be earlier than or equal to end date."
        )

    report_files = []

    if reports_dir.exists():
        for file_path in reports_dir.iterdir():

            if not file_path.is_file() or file_path.suffix.lower() not in (
                ".json", ".csv"
            ):
                continue

            file_stat = file_path.stat()
            modified_at = datetime.fromtimestamp(file_stat.st_mtime)

            report_format = file_path.suffix.lower().replace(".", "")

            if format and report_format != format.lower():
                continue

            if start_date and modified_at < start_date:
                continue

            if end_date and modified_at > end_date:
                continue

            report_files.append({
                "name": file_path.name,
                "format": report_format,
                "size_bytes": file_stat.st_size,
                "modified_at": modified_at.isoformat()
            })

    report_files.sort(
        key=lambda item: item["modified_at"],
        reverse=True
    )

    total_records = len(report_files)
    total_pages = max(
        1,
        (total_records + page_size - 1) // page_size
    )

    start_index = (page - 1) * page_size
    paginated_reports = report_files[
        start_index:start_index + page_size
    ]

    return {
        "reports": paginated_reports,
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total_records": total_records,
            "total_pages": total_pages
        }
    }
    
# ==================================================
# GENERATE THREAT SCORE REPORTS
# ==================================================

@app.post("/reports/generate")
def generate_threat_score_reports(request: ReportGenerateRequest):

    db = SessionLocal()

    try:
        score_record = (
            db.query(ThreatScore)
            .filter(ThreatScore.id == request.score_id)
            .first()
        )

        if score_record is None:
            raise HTTPException(
                status_code=404,
                detail="Threat score record not found."
            )

        report_data = {
            "report_type": "threat_score",
            "score_id": score_record.id,
            "score": score_record.score,
            "level": score_record.level,
            "timestamp": score_record.timestamp,
            "modifications": score_record.modifications,
            "renames": score_record.renames,
            "entropy": score_record.entropy,
            "cpu_spike": score_record.cpu_spike,
            "unknown_process": score_record.unknown_process,
            "signals": score_record.signals
        }

        json_path = generate_json_report(report_data)
        csv_path = generate_csv_report(report_data)

        return {
            "message": "Threat score reports generated successfully.",
            "score_id": score_record.id,
            "reports": {
                "json": Path(json_path).name,
                "csv": Path(csv_path).name
            }
        }

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Report generation failed: {error}"
        )

    finally:
        db.close()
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
def incidents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    level: Optional[str] = None,
    status: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None
):
    db = SessionLocal()

    try:
        query = db.query(Incident)

        # Severity filter
        if level:
            query = query.filter(
                Incident.level == level.upper()
            )

        # Status filter
        if status:
            query = query.filter(
                Incident.status == status.upper()
            )

        # Start date/time filter
        if start_date:
            query = query.filter(
                Incident.timestamp >= start_date.isoformat()
            )

        # End date/time filter
        if end_date:
            query = query.filter(
                Incident.timestamp <= end_date.isoformat()
            )

        # Count matching records before pagination
        total_records = query.count()

        total_pages = max(
            1,
            (total_records + page_size - 1) // page_size
        )

        # Retrieve only the requested page
        records = (
            query
            .order_by(Incident.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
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
            ],
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total_records": total_records,
                "total_pages": total_pages
            }
        }

    finally:
        db.close()


# ==================================================
# CLOSE INCIDENT
# ==================================================

@app.patch("/incidents/{incident_id}/close")
def close_incident(incident_id: int):
    db = SessionLocal()

    try:
        incident = (
            db.query(Incident)
            .filter(Incident.id == incident_id)
            .first()
        )

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found."
            )

        if incident.status.upper() != "OPEN":
            raise HTTPException(
                status_code=409,
                detail="Incident is already closed."
            )

        incident.status = "CLOSED"
        incident.closed_at = datetime.now().astimezone().isoformat()

        # Close all OPEN alerts linked to this incident.
        db.query(Alert).filter(
            Alert.incident_id == incident.id,
            Alert.status == "OPEN"
        ).update(
            {"status": "CLOSED"},
            synchronize_session=False
        )

        db.commit()
        db.refresh(incident)

        return {
            "message": "Incident closed successfully.",
            "incident_id": incident.id,
            "status": incident.status
        }

    except HTTPException:
        raise

    except Exception as error:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to close incident."
        ) from error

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
