from app.core.config import load_config
from app.core.logger import get_logger

from app.database.db import engine
from app.database.models import Base

from app.detectors.file_monitor import start_monitor

logger = get_logger()

config = load_config()

logger.info("RDRS Started")

Base.metadata.create_all(engine)

logger.info("Database Created")

watch_path = config["watch_paths"][0]

start_monitor(watch_path)
