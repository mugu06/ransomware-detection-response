import time

import psutil

from app.core.config import load_config
from app.core.logger import get_logger
from app.database.db import SessionLocal
from app.database.models import Process


logger = get_logger("system")


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

config = load_config()

thresholds = config.get("thresholds", {})

CPU_THRESHOLD = float(
    thresholds.get("cpu_percent", 80.0)
)

TRUSTED_PROCESSES = {
    name.lower()
    for name in config.get("trusted_process_names", [])
}
# Prime the system-wide CPU measurement.
# The next call to cpu_percent(interval=None) will return
# a meaningful measurement rather than the initial 0.0.
psutil.cpu_percent(interval=None)



def calculate_process_metrics(processes):
    """
    Calculate system CPU usage and unknown-process metrics.

    System CPU is sampled over one second to reduce
    sensitivity to brief fluctuations.
    """

    system_cpu = psutil.cpu_percent(interval=1.0)

    unknown_process = 0

    if TRUSTED_PROCESSES:
        unknown_process = sum(
            1
            for item in processes
            if item["name"].lower() not in TRUSTED_PROCESSES
        )

    metrics = {
        "cpu_spike": round(system_cpu, 2),
        "unknown_process": unknown_process
    }

    return metrics

# --------------------------------------------------
# COLLECT PROCESS INFORMATION
# --------------------------------------------------

def get_processes(sample_interval=0.2):
    """
    Collect process metadata and CPU/memory usage.

    CPU usage is sampled over a short interval.
    Processes that disappear or deny access are skipped.
    """

    processes = []

    process_objects = []

    # First pass: initialize CPU measurements.
    for process in psutil.process_iter():

        try:
            process.cpu_percent(interval=None)
            process_objects.append(process)

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    # Allow time for CPU usage to be measured.
    time.sleep(max(0.0, sample_interval))

    # Second pass: collect process information.
    for process in process_objects:

        try:
            with process.oneshot():

                pid = process.pid

                name = process.name() or "Unknown"

                executable_path = None

                parent_pid = None
                parent_name = None

                cpu_percent = process.cpu_percent(
                    interval=None
                )

                memory_percent = process.memory_percent()

                memory_info = process.memory_info()

                try:
                    executable_path = process.exe()
                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied
                ):
                    pass

                try:
                    parent_pid = process.ppid()

                    parent = process.parent()

                    if parent:
                        parent_name = parent.name()

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied
                ):
                    pass

                process_data = {
                    "pid": pid,
                    "name": name,
                    "executable_path": executable_path,
                    "parent_pid": parent_pid,
                    "parent_name": parent_name,
                    "cpu_percent": round(cpu_percent, 2),
                    "memory_percent": round(memory_percent, 2),
                    "memory_rss": memory_info.rss
                }

                processes.append(process_data)

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    logger.info(
        f"Collected {len(processes)} process records."
    )

    return processes


# --------------------------------------------------
# SAVE PROCESS INFORMATION TO SQLITE
# --------------------------------------------------

def save_process_snapshot(processes):
    """
    Save the collected process snapshot to SQLite.
    """

    if not processes:
        logger.warning(
            "No process records available to save."
        )
        return 0

    db = SessionLocal()

    try:

        records = []

        for item in processes:

            record = Process(
                pid=item["pid"],
                name=item["name"],
                executable_path=item["executable_path"],
                parent_pid=item["parent_pid"],
                parent_name=item["parent_name"],
                cpu_percent=item["cpu_percent"],
                memory_percent=item["memory_percent"],
                memory_rss=item["memory_rss"]
            )

            records.append(record)

        db.add_all(records)

        db.commit()

        logger.info(
            f"Saved {len(records)} process records to database."
        )

        return len(records)

    except Exception as error:

        db.rollback()

        logger.exception(
            f"Process database saving failed: {error}"
        )

        return 0

    finally:
        db.close()


# --------------------------------------------------
# PROCESS THREAT METRICS
# --------------------------------------------------

def get_process_metrics():
    """
    Collect process information and calculate threat metrics.
    """

    processes = get_processes()

    metrics = calculate_process_metrics(processes)

    logger.info(
        f"Process metrics: {metrics}"
    )

    return metrics

# --------------------------------------------------
# COMPLETE PROCESS MONITORING CYCLE
# --------------------------------------------------

def monitor_processes():
    """
    Collect, save, and calculate process metrics.
    """

    processes = get_processes()

    saved_count = save_process_snapshot(processes)

    metrics = calculate_process_metrics(processes)

    logger.info(
        f"Process monitoring completed. "
        f"Saved={saved_count}, Metrics={metrics}"
    )

    return metrics