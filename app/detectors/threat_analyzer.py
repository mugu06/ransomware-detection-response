
from datetime import datetime, timedelta

from sqlalchemy import text

from app.core.config import load_config
from app.database.db import engine, SessionLocal
from app.database.models import Process

from app.detectors.entropy_analyzer import (
    latest_file_entropy
)


# --------------------------------------------------
# GET FILE EVENT COUNTS
# --------------------------------------------------


def get_event_counts():
    """
    Count distinct files modified and renamed
    within the configured analysis time window.
    """

    config = load_config()
    window_seconds = config["analysis_window_seconds"]

    window_start = (
        datetime.now() - timedelta(seconds=window_seconds)
    ).isoformat()

    try:
        with engine.connect() as conn:

            modify_count = conn.execute(
                text("""
                    SELECT COUNT(DISTINCT file_path)
                    FROM file_events
                    WHERE event_type = 'MODIFY'
                    AND timestamp >= :window
                """),
                {"window": window_start}
            ).scalar() or 0

            rename_count = conn.execute(
                text("""
                    SELECT COUNT(DISTINCT old_path)
                    FROM file_events
                    WHERE event_type = 'RENAME'
                    AND timestamp >= :window
                """),
                {"window": window_start}
            ).scalar() or 0

        return int(modify_count), int(rename_count)

    except Exception as error:
        print(f"Could not retrieve file event counts: {error}")
        return 0, 0


# --------------------------------------------------
# GET PROCESS METRICS
# --------------------------------------------------

def get_process_metrics():
    """
    Retrieve recent process metrics.

    Unknown processes are counted only when the user
    has configured a trusted-process allowlist.

    An empty allowlist does not classify every process
    as unknown.
    """

    config = load_config()

    window_seconds = config["analysis_window_seconds"]

    window_start = (
        datetime.now() - timedelta(
            seconds=window_seconds
        )
    ).isoformat()

    trusted_processes = {
        name.casefold()
        for name in config.get("trusted_processes", [])
        if isinstance(name, str)
    }

    db = SessionLocal()

    try:

        recent_processes = (
            db.query(
                Process.pid,
                Process.name,
                Process.cpu_percent
            )
            .filter(
                Process.timestamp >= window_start
            )
            .all()
        )

        cpu_spike = max(
            (
                float(process.cpu_percent or 0.0)
                for process in recent_processes
            ),
            default=0.0
        )

        # Do not label all processes as unknown
        # until a trusted-process list is configured.
        if not trusted_processes:

            unknown_process_count = 0

        else:

            unknown_pids = {
                process.pid
                for process in recent_processes
                if process.name
                and process.name.casefold() not in trusted_processes
            }

            unknown_process_count = len(unknown_pids)

        return {
            "cpu_spike": cpu_spike,
            "unknown_process": unknown_process_count
        }

    except Exception as error:

        print(
            f"Could not retrieve process metrics: {error}"
        )

        return {
            "cpu_spike": 0.0,
            "unknown_process": 0
        }

    finally:

        db.close()


# --------------------------------------------------
# GET ALL DETECTION METRICS
# --------------------------------------------------

def get_detection_metrics():
    """
    Collect all current detection signals.
    """

    modifications, renames = get_event_counts()

    entropy = latest_file_entropy()

    process_metrics = get_process_metrics()

    return {
        "modifications": modifications,
        "renames": renames,
        "entropy": entropy,
        "cpu_spike": process_metrics["cpu_spike"],
        "unknown_process": process_metrics["unknown_process"]
    }
