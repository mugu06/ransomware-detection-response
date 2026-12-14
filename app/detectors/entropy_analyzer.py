
from sqlalchemy import text

from app.database.db import engine


# --------------------------------------------------
# GET LATEST FILE ENTROPY
# --------------------------------------------------

def latest_file_entropy():
    """
    Retrieve the entropy value recorded for the latest
    relevant file modification or rename event.

    Uses the stored event value so deleted or moved files
    do not cause an unnecessary second file read.
    """

    try:

        with engine.connect() as conn:

            result = conn.execute(
                text(
                    """
                    SELECT entropy
                    FROM file_events
                    WHERE event_type IN ('MODIFY', 'RENAME')
                    ORDER BY id DESC
                    LIMIT 1
                    """
                )
            ).fetchone()

        if result and result[0] is not None:

            return float(result[0])

        return 0.0

    except Exception as error:

        print(
            f"Could not retrieve latest file entropy: {error}"
        )

        return 0.0
