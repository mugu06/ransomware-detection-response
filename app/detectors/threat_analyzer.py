from sqlalchemy import text
from app.database.db import engine

from datetime import (
    datetime,
    timedelta
)


def get_event_counts():

    window_start = (
        datetime.now()
        - timedelta(seconds=60)
    ).isoformat()

    with engine.connect() as conn:

        modify_count = conn.execute(
            text(
                """
                SELECT COUNT(*)
                FROM file_events
                WHERE event_type='MODIFY'
                AND timestamp >= :window
                """
            ),
            {
                "window": window_start
            }
        ).scalar()

        rename_count = conn.execute(
            text(
                """
                SELECT COUNT(*)
                FROM file_events
                WHERE event_type='RENAME'
                AND timestamp >= :window
                """
            ),
            {
                "window": window_start
            }
        ).scalar()

    return (
        modify_count,
        rename_count
    )