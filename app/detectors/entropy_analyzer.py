
from app.detectors.threat_analyzer import latest_file_entropy as get_latest_entropy


def latest_file_entropy():
    """
    Retrieve the latest active file entropy value.
    Uses the shared threat analyzer implementation.
    """
    return get_latest_entropy()


def get_latest_file_entropy():
    """
    Alternative function name for compatibility.
    """
    return latest_file_entropy()
