
from app.core.config import load_config
from app.core.logger import get_logger

from app.database.db import init_db

from app.detectors.file_monitor import start_monitor


logger = get_logger("system")


def main():

    logger.info("RDRS starting...")

    # Initialize SQLite database.
    init_db()

    logger.info("Database initialization completed.")

    # Load configuration.
    config = load_config()

    # Simulation mode must remain enabled.
    if not config["simulation_mode"]:

        raise RuntimeError(
            "RDRS requires simulation_mode=true "
            "for this development build."
        )

    # Start monitoring the configured sandbox.
    watch_path = config["watch_paths"][0]

    logger.info(
        f"Starting monitoring: {watch_path}"
    )

    start_monitor(watch_path)


if __name__ == "__main__":
    main()
