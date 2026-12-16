
import os
from pathlib import Path

from loguru import logger

from app.core.config import load_config


# --------------------------------------------------
# LOGGER INITIALIZATION
# --------------------------------------------------

_configured = False


def setup_logger():
    global _configured

    if _configured:
        return

    config = load_config()

    logs_dir = Path(config["logs_dir"])

    logs_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    # Each application process gets separate log files.
    process_id = os.getpid()

    # Remove only handlers previously added by this setup
    # within the current process.
    for handler_id in getattr(
        setup_logger,
        "_handler_ids",
        []
    ):
        try:
            logger.remove(handler_id)
        except ValueError:
            pass

    handler_ids = []

    # --------------------------------------------------
    # SYSTEM LOG
    # --------------------------------------------------

    handler_ids.append(
        logger.add(
            str(logs_dir / f"system_{process_id}.log"),
            rotation="1 MB",
            retention="10 days",
            compression="zip",
            level="DEBUG",
            encoding="utf-8"
        )
    )

    # --------------------------------------------------
    # ERROR LOG
    # --------------------------------------------------

    handler_ids.append(
        logger.add(
            str(logs_dir / f"errors_{process_id}.log"),
            rotation="1 MB",
            retention="10 days",
            compression="zip",
            level="ERROR",
            encoding="utf-8"
        )
    )

    # --------------------------------------------------
    # EVENT LOG
    # --------------------------------------------------

    handler_ids.append(
        logger.add(
            str(logs_dir / f"events_{process_id}.log"),
            rotation="1 MB",
            retention="10 days",
            compression="zip",
            level="INFO",
            filter=lambda record: (
                record["extra"].get("log_type") == "events"
            ),
            encoding="utf-8"
        )
    )

    # --------------------------------------------------
    # ALERT LOG
    # --------------------------------------------------

    handler_ids.append(
        logger.add(
            str(logs_dir / f"alerts_{process_id}.log"),
            rotation="1 MB",
            retention="10 days",
            compression="zip",
            level="WARNING",
            filter=lambda record: (
                record["extra"].get("log_type") == "alerts"
            ),
            encoding="utf-8"
        )
    )

    # --------------------------------------------------
    # AUDIT LOG
    # --------------------------------------------------

    handler_ids.append(
        logger.add(
            str(logs_dir / f"audit_{process_id}.log"),
            rotation="1 MB",
            retention="30 days",
            compression="zip",
            level="INFO",
            filter=lambda record: (
                record["extra"].get("log_type") == "audit"
            ),
            encoding="utf-8"
        )
    )

    setup_logger._handler_ids = handler_ids

    _configured = True


# --------------------------------------------------
# GET LOGGER
# --------------------------------------------------

def get_logger(log_type="system"):

    setup_logger()

    allowed_types = {
        "system",
        "events",
        "alerts",
        "audit"
    }

    if log_type not in allowed_types:
        raise ValueError(
            f"Invalid logger type: {log_type}"
        )

    return logger.bind(
        log_type=log_type
    )
