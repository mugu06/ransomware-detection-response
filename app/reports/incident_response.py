from datetime import datetime


def create_incident(
        score,
        level,
        modifications,
        renames
):

    incident = {

        "timestamp":
        datetime.now().isoformat(),

        "score":
        score,

        "level":
        level,

        "modifications":
        modifications,

        "renames":
        renames,

        "status":
        "OPEN"
    }

    return incident