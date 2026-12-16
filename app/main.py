
import time

from app.core.config import load_config
from app.core.logger import get_logger
from app.database.db import init_db
from app.detectors.file_monitor import start_monitor, stop_monitor

logger = get_logger("system")


def main():
    logger.info("RDRS monitoring service starting...")

    init_db()
    logger.info("Database initialization completed.")

    config = load_config()

    if not config["simulation_mode"]:
        raise RuntimeError(
            "RDRS requires simulation_mode=true "
            "for this development build."
        )

    watch_path = config["watch_paths"][0]

    logger.info(f"Starting monitoring: {watch_path}")

    try:
        start_monitor(watch_path)

        logger.info(
            "RDRS monitoring service is running. "
            "Press Ctrl+C to stop."
        )

        # Keep this independent process alive.
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        logger.info("Shutdown requested.")

    finally:
        stop_monitor()
        logger.info("RDRS monitoring service stopped.")


if __name__ == "__main__":
    main()
