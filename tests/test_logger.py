
from pathlib import Path

import pytest
from loguru import logger

from app.core import logger as logger_module


def test_get_logger_rejects_invalid_type():
    with pytest.raises(ValueError, match="Invalid logger type"):
        logger_module.get_logger("invalid")


def test_setup_logger_creates_log_files(tmp_path, monkeypatch):
    monkeypatch.setattr(
        logger_module,
        "load_config",
        lambda: {"logs_dir": str(tmp_path)},
    )

    monkeypatch.setattr(logger_module, "_configured", False)

    logger_module.setup_logger()

    try:
        assert (tmp_path / f"system_{logger_module.os.getpid()}.log").exists()

        test_logger = logger_module.get_logger("system")
        test_logger.info("Logger test message")

        logger.complete()

        assert (tmp_path / f"system_{logger_module.os.getpid()}.log").exists()
    finally:
        for handler_id in getattr(
            logger_module.setup_logger,
            "_handler_ids",
            [],
        ):
            try:
                logger.remove(handler_id)
            except ValueError:
                pass

        logger_module.setup_logger._handler_ids = []
        logger_module._configured = False


def test_get_logger_rejects_all_unsupported_types():
    for invalid_type in ("", "debug", "security", None):
        with pytest.raises(ValueError):
            logger_module.get_logger(invalid_type)


def test_setup_logger_handles_stale_handler_id(tmp_path, monkeypatch):
    monkeypatch.setattr(
        logger_module,
        "load_config",
        lambda: {"logs_dir": str(tmp_path)},
    )

    monkeypatch.setattr(logger_module, "_configured", False)

    # Simulate a handler that has already been removed.
    logger_module.setup_logger._handler_ids = [999999]

    logger_module.setup_logger()

    assert logger_module._configured is True
    assert len(logger_module.setup_logger._handler_ids) == 5

    for handler_id in logger_module.setup_logger._handler_ids:
        logger.remove(handler_id)

    logger_module.setup_logger._handler_ids = []
    logger_module._configured = False
