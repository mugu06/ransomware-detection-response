
from pathlib import Path

import yaml


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]
CONFIG_PATH = BASE_DIR / "config.yaml"


# --------------------------------------------------
# DEFAULT CONFIGURATION
# --------------------------------------------------

DEFAULT_CONFIG = {
    "watch_paths": [
        str(BASE_DIR / "data" / "sandbox")
    ],

    "quarantine_dir": str(
        BASE_DIR / "data" / "quarantine"
    ),

    "reports_dir": str(
        BASE_DIR / "generated_reports"
    ),

    "logs_dir": str(
        BASE_DIR / "logs"
    ),

    "analysis_window_seconds": 60,

    "thresholds": {
        "modifications": 3,
        "renames": 2,
        "entropy": 3.0,
        "cpu_percent": 80.0,
        "unknown_process": 1
    },

    "simulation_mode": True
}


# --------------------------------------------------
# PATH NORMALIZATION
# --------------------------------------------------

def resolve_path(path_value):

    path = Path(path_value)

    if not path.is_absolute():
        path = BASE_DIR / path

    return path.resolve()


# --------------------------------------------------
# LOAD CONFIGURATION
# --------------------------------------------------

def load_config():

    config = DEFAULT_CONFIG.copy()

    if not CONFIG_PATH.exists():

        print(
            f"Configuration file not found: {CONFIG_PATH}"
        )

        print("Using default configuration.")

    else:

        try:

            with open(
                CONFIG_PATH,
                "r",
                encoding="utf-8"
            ) as file:

                user_config = yaml.safe_load(file) or {}

            if not isinstance(user_config, dict):

                raise ValueError(
                    "config.yaml must contain a YAML dictionary."
                )

            # Merge top-level configuration.
            config.update(user_config)

            # Merge thresholds separately.
            default_thresholds = DEFAULT_CONFIG["thresholds"].copy()

            user_thresholds = user_config.get(
                "thresholds",
                {}
            )

            if not isinstance(user_thresholds, dict):

                raise ValueError(
                    "The thresholds section must be a dictionary."
                )

            default_thresholds.update(user_thresholds)

            config["thresholds"] = default_thresholds

        except (OSError, yaml.YAMLError, ValueError) as error:

            raise RuntimeError(
                f"Failed to load configuration: {error}"
            ) from error

    # Validate watch paths.
    watch_paths = config.get("watch_paths")

    if not isinstance(watch_paths, list) or not watch_paths:

        raise ValueError(
            "watch_paths must be a non-empty list."
        )

    config["watch_paths"] = [
        str(resolve_path(path))
        for path in watch_paths
    ]

    # Resolve other directory paths.
    for key in (
        "quarantine_dir",
        "reports_dir",
        "logs_dir"
    ):

        config[key] = str(
            resolve_path(config[key])
        )

    # Validate analysis window.
    window = config.get("analysis_window_seconds")

    if not isinstance(window, (int, float)) or window <= 0:

        raise ValueError(
            "analysis_window_seconds must be greater than zero."
        )

    # Validate simulation mode.
    if not isinstance(config.get("simulation_mode"), bool):

        raise ValueError(
            "simulation_mode must be true or false."
        )

    # Validate threshold values.
    thresholds = config["thresholds"]

    for key in (
        "modifications",
        "renames",
        "entropy",
        "cpu_percent",
        "unknown_process"
    ):

        if key not in thresholds:

            raise ValueError(
                f"Missing detection threshold: {key}"
            )

        value = thresholds[key]

        if not isinstance(value, (int, float)) or value < 0:

            raise ValueError(
                f"Invalid threshold value for {key}: {value}"
            )

    return config
