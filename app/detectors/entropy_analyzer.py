from app.core.entropy import (
    file_entropy
)

from app.database.db import engine

from sqlalchemy import text

def latest_file_entropy():

    with engine.connect() as conn:

        result = conn.execute(
            text(
                """
                SELECT file_path
                FROM file_events
                ORDER BY id DESC
                LIMIT 1
                """
            )
        ).fetchone()

    if result:

        return file_entropy(
            result.file_path
        )

    return 0