
from app.core.config import load_config


# --------------------------------------------------
# THREAT SCORE WEIGHTS
# --------------------------------------------------

WEIGHTS = {
    "modifications": 40,
    "renames": 30,
    "entropy": 25,
    "cpu_spike": 15,
    "unknown_process": 10
}


# --------------------------------------------------
# CALCULATE THREAT SCORE
# --------------------------------------------------

def calculate_threat_score(
    modifications=0,
    renames=0,
    entropy=0.0,
    cpu_spike=0.0,
    unknown_process=0
):
    """
    Calculate a threat score from 0 to 100.

    Detection signals:
        Rapid modifications : 40 points
        Mass renaming       : 30 points
        High entropy        : 25 points
        CPU spike           : 15 points
        Unknown process     : 10 points
    """

    config = load_config()
    thresholds = config["thresholds"]

    score = 0

    # --------------------------------------------------
    # 1. RAPID FILE MODIFICATIONS
    # --------------------------------------------------

    if modifications >= thresholds["modifications"]:

        score += WEIGHTS["modifications"]

    # --------------------------------------------------
    # 2. MASS FILE RENAMING
    # --------------------------------------------------

    if renames >= thresholds["renames"]:

        score += WEIGHTS["renames"]

    # --------------------------------------------------
    # 3. HIGH FILE ENTROPY
    # --------------------------------------------------

    if entropy >= thresholds["entropy"]:

        score += WEIGHTS["entropy"]

    # --------------------------------------------------
    # 4. CPU SPIKE
    # --------------------------------------------------

    if cpu_spike >= thresholds["cpu_percent"]:

        score += WEIGHTS["cpu_spike"]

    # --------------------------------------------------
    # 5. UNKNOWN PROCESS
    # --------------------------------------------------

    if unknown_process >= thresholds["unknown_process"]:

        score += WEIGHTS["unknown_process"]

    return min(score, 100)


# --------------------------------------------------
# THREAT LEVEL CLASSIFICATION
# --------------------------------------------------

def threat_level(score):

    if score < 40:

        return "NORMAL"

    elif score < 70:

        return "WARNING"

    else:

        return "CRITICAL"
