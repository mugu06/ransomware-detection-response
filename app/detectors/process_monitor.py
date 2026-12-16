
import time

import psutil

from app.core.logger import get_logger
from app.database.db import SessionLocal
from app.database.models import Process, SystemMetric
from app.core.config import load_config, get_trusted_processes

logger = get_logger("system")


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

config = load_config()

thresholds = config.get("thresholds", {})

CPU_THRESHOLD = float(
    thresholds.get("cpu_percent", 80.0)
)

TRUSTED_PROCESSES = get_trusted_processes()

# Prime system-wide CPU measurement.
psutil.cpu_percent(interval=None)


# --------------------------------------------------
# COLLECT PROCESS INFORMATION
# --------------------------------------------------

def get_processes(sample_interval=0.2):
    """
    Collect process metadata, CPU/memory usage,
    and cumulative disk-write bytes.
    """

    processes = []
    process_objects = []

    # First pass: initialize process CPU measurements.
    for process in psutil.process_iter():

        try:
            # Exclude Windows System Idle Process.
            if process.pid == 0:
                continue

            process.cpu_percent(interval=None)
            process_objects.append(process)
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            OSError
        ):
            continue

    # Allow time for process CPU sampling.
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
                disk_write_bytes = None

                cpu_percent = process.cpu_percent(
                    interval=None
                )

                memory_percent = process.memory_percent()
                memory_info = process.memory_info()

                # Collect executable path.
                try:
                    executable_path = process.exe()

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    OSError
                ):
                    pass

                # Collect parent process information.
                try:
                    parent_pid = process.ppid()
                    parent = process.parent()

                    if parent:
                        parent_name = parent.name()

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    OSError
                ):
                    pass

                # Collect cumulative disk-write information.
                try:
                    io_stats = process.io_counters()

                    disk_write_bytes = getattr(
                        io_stats,
                        "write_bytes",
                        None
                    )

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    NotImplementedError,
                    OSError
                ):
                    disk_write_bytes = None

                process_data = {
                    "pid": pid,
                    "name": name,
                    "executable_path": executable_path,
                    "parent_pid": parent_pid,
                    "parent_name": parent_name,
                    "cpu_percent": round(cpu_percent, 2),
                    "memory_percent": round(memory_percent, 2),
                    "memory_rss": memory_info.rss,
                    "disk_write_bytes": disk_write_bytes
                }

                processes.append(process_data)

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            OSError
        ):
            continue

    logger.info(
        f"Collected {len(processes)} process records."
    )

    return processes


# --------------------------------------------------
# SAVE PROCESS INFORMATION
# --------------------------------------------------

def save_process_snapshot(processes):
    """Save individual process snapshots to SQLite."""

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
                memory_rss=item["memory_rss"],
                disk_write_bytes=item["disk_write_bytes"]
            )

            records.append(record)

        db.add_all(records)
        db.commit()

        logger.info(
            f"Saved {len(records)} process records."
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
# SAVE SYSTEM-WIDE CPU METRIC
# --------------------------------------------------

def save_system_metric(cpu_percent):
    """Save one system-wide CPU measurement to SQLite."""

    db = SessionLocal()

    try:

        metric = SystemMetric(
            cpu_percent=round(float(cpu_percent), 2)
        )

        db.add(metric)
        db.commit()

        logger.info(
            f"Saved system CPU metric: {metric.cpu_percent}%"
        )

        return True

    except Exception as error:

        db.rollback()

        logger.exception(
            f"System CPU metric saving failed: {error}"
        )

        return False

    finally:
        db.close()


# --------------------------------------------------
# CALCULATE SYSTEM METRICS
# --------------------------------------------------

def calculate_process_metrics(processes):
    """
    Calculate system-wide CPU and unknown-process metrics.

    CPU percentage represents the whole computer,
    not the highest individual process CPU percentage.
    """

    system_cpu = psutil.cpu_percent(interval=1.0)

    unknown_process = 0

    if TRUSTED_PROCESSES:

        unknown_process = sum(
            1
            for item in processes
            if item["name"].casefold() not in TRUSTED_PROCESSES
        )

    metrics = {
        "cpu_spike": round(system_cpu, 2),
        "unknown_process": unknown_process
    }

    save_system_metric(system_cpu)

    return metrics


# --------------------------------------------------
# GET PROCESS METRICS
# --------------------------------------------------

def get_process_metrics():
    """Collect process information and calculate metrics."""

    processes = get_processes()

    metrics = calculate_process_metrics(processes)

    logger.info(
        f"Process metrics: {metrics}"
    )

    return metrics


# --------------------------------------------------
# COMPLETE MONITORING CYCLE
# --------------------------------------------------

def monitor_processes():
    """
    Collect processes, save snapshots and record system CPU.
    """

    processes = get_processes()

    saved_count = save_process_snapshot(processes)

    metrics = calculate_process_metrics(processes)

    logger.info(
        f"Process monitoring completed. "
        f"Saved={saved_count}, Metrics={metrics}"
    )

    return metrics
