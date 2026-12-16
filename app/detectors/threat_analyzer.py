
from datetime import datetime, timedelta

from sqlalchemy import text, func

from app.core.config import load_config, get_trusted_processes
from app.database.db import engine, SessionLocal
from app.database.models import Process, SystemMetric


# --------------------------------------------------
# ANALYSIS WINDOW
# --------------------------------------------------

def get_window_start():
    """Calculate the beginning of the configured analysis window."""

    config = load_config()
    window_seconds = config["analysis_window_seconds"]

    return (
        datetime.now() - timedelta(seconds=window_seconds)
    ).isoformat()


# --------------------------------------------------
# ACTIVE FILE ENTROPY QUERY
# --------------------------------------------------

ACTIVE_FILE_ENTROPY_CTE = """
    WITH event_paths AS (

        -- CREATE, MODIFY and DELETE events affect file_path.
        SELECT
            id,
            event_type,
            file_path AS tracked_path,
            entropy
        FROM file_events
        WHERE event_type IN ('CREATE', 'MODIFY', 'DELETE')
          AND timestamp >= :window_start

        UNION ALL

        -- A rename removes the old path.
        SELECT
            id,
            'DELETE' AS event_type,
            old_path AS tracked_path,
            NULL AS entropy
        FROM file_events
        WHERE event_type = 'RENAME'
          AND old_path IS NOT NULL
          AND old_path <> ''
          AND timestamp >= :window_start

        UNION ALL

        -- A rename creates the new tracked path.
        SELECT
            id,
            'RENAME' AS event_type,
            COALESCE(NULLIF(new_path, ''), file_path) AS tracked_path,
            entropy
        FROM file_events
        WHERE event_type = 'RENAME'
          AND timestamp >= :window_start
    ),

    latest_events AS (
        SELECT
            tracked_path,
            MAX(id) AS latest_id
        FROM event_paths
        WHERE tracked_path IS NOT NULL
          AND tracked_path <> ''
        GROUP BY tracked_path
    ),

    active_file_events AS (
        SELECT
            event_paths.id,
            event_paths.tracked_path,
            event_paths.entropy
        FROM event_paths
        INNER JOIN latest_events
            ON event_paths.tracked_path = latest_events.tracked_path
           AND event_paths.id = latest_events.latest_id
        WHERE event_paths.event_type IN ('MODIFY', 'RENAME')
          AND event_paths.entropy IS NOT NULL
    )
"""


# --------------------------------------------------
# AVERAGE FILE ENTROPY
# --------------------------------------------------

def get_average_file_entropy():
    """
    Calculate average entropy for the latest active
    MODIFY or RENAME event of each tracked file.

    DELETE events invalidate previous file measurements.
    RENAME events remove the old path and track the new path.
    """

    window_start = get_window_start()

    query = text(
        ACTIVE_FILE_ENTROPY_CTE
        + """
        SELECT AVG(entropy)
        FROM active_file_events
        """
    )

    try:
        with engine.connect() as connection:

            result = connection.execute(
                query,
                {"window_start": window_start}
            ).scalar()

        return (
            round(float(result), 4)
            if result is not None
            else 0.0
        )

    except Exception as error:

        print(f"Could not calculate average entropy: {error}")

        return 0.0


# --------------------------------------------------
# LATEST FILE ENTROPY
# --------------------------------------------------

def latest_file_entropy():
    """
    Retrieve the latest entropy measurement among
    currently active files in the analysis window.
    """

    window_start = get_window_start()

    query = text(
        ACTIVE_FILE_ENTROPY_CTE
        + """
        SELECT entropy
        FROM active_file_events
        ORDER BY id DESC
        LIMIT 1
        """
    )

    try:
        with engine.connect() as connection:

            result = connection.execute(
                query,
                {"window_start": window_start}
            ).scalar()

        return float(result) if result is not None else 0.0

    except Exception as error:

        print(f"Could not retrieve latest entropy: {error}")

        return 0.0


# --------------------------------------------------
# FILE EVENT COUNTS
# --------------------------------------------------

def get_event_counts():
    """Count distinct modified and renamed files in the window."""

    window_start = get_window_start()

    try:
        with engine.connect() as connection:

            modifications = connection.execute(
                text("""
                    SELECT COUNT(DISTINCT file_path)
                    FROM file_events
                    WHERE event_type = 'MODIFY'
                      AND timestamp >= :window_start
                """),
                {"window_start": window_start}
            ).scalar() or 0

            renames = connection.execute(
                text("""
                    SELECT COUNT(DISTINCT old_path)
                    FROM file_events
                    WHERE event_type = 'RENAME'
                      AND timestamp >= :window_start
                """),
                {"window_start": window_start}
            ).scalar() or 0

        return int(modifications), int(renames)

    except Exception as error:

        print(f"Could not retrieve event counts: {error}")

        return 0, 0


# --------------------------------------------------
# PROCESS METRICS
# --------------------------------------------------

def get_process_metrics():
    """
    Retrieve system CPU and process information from SQLite.

    Does not start a new process scan.
    """

    window_start = get_window_start()
    trusted_processes = get_trusted_processes()

    db = SessionLocal()

    try:

        # Get the latest saved system-wide CPU measurement.
        system_metric = (
            db.query(SystemMetric.cpu_percent)
            .filter(SystemMetric.timestamp >= window_start)
            .order_by(SystemMetric.id.desc())
            .first()
        )

        cpu_spike = (
            round(float(system_metric[0]), 2)
            if system_metric is not None
            else 0.0
        )

        # Get the latest saved record for each process ID
        # within the configured analysis window.
        latest_process_ids = (
            db.query(
                func.max(Process.id).label("latest_id")
            )
            .filter(Process.timestamp >= window_start)
            .group_by(Process.pid)
            .subquery()
        )

        recent_processes = (
            db.query(Process)
            .join(
                latest_process_ids,
                Process.id == latest_process_ids.c.latest_id
            )
            .all()
        )

        # Count processes that are not in the trusted list.
        # Missing or empty names are treated as "Unknown".
        unknown_process_count = 0

        if trusted_processes:
            unknown_process_count = sum(
                1
                for process in recent_processes
                if str(process.name or "Unknown").casefold()
                not in trusted_processes
            )

        return {
            "cpu_spike": cpu_spike,
            "unknown_process": unknown_process_count
        }

    except Exception as error:

        print(f"Could not retrieve process metrics: {error}")

        return {
            "cpu_spike": 0.0,
            "unknown_process": 0
        }

    finally:
        db.close()
# --------------------------------------------------
# ALL DETECTION METRICS
# --------------------------------------------------

def get_detection_metrics():
    """Collect all current detection signals."""

    modifications, renames = get_event_counts()

    average_entropy = get_average_file_entropy()

    process_metrics = get_process_metrics()

    return {
        "modifications": modifications,
        "renames": renames,
        "entropy": average_entropy,
        "cpu_spike": process_metrics["cpu_spike"],
        "unknown_process": process_metrics["unknown_process"]
    }
