
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_PATH = DATA_DIR / "rdrs.db"

DATABASE_URL = f"sqlite:///{DATABASE_PATH.as_posix()}"


# --------------------------------------------------
# DATABASE ENGINE
# --------------------------------------------------

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

def init_db():
    """
    Initialize database tables and safely migrate
    missing columns without deleting existing records.
    """

    from app.database.models import Base

    migrations = {
        "file_events": {
            "old_path": "TEXT",
            "new_path": "TEXT",
            "file_extension": "TEXT",
            "file_size": "INTEGER",
            "process_id": "INTEGER"
        },
        "processes": {
            "executable_path": "TEXT",
            "parent_pid": "INTEGER",
            "parent_name": "TEXT",
            "cpu_percent": "FLOAT",
            "memory_percent": "FLOAT",
            "memory_rss": "INTEGER",
            "disk_write_bytes": "INTEGER",
            "timestamp": "TEXT"
        },
        "alerts": {
            "status": "TEXT",
            "incident_id": "INTEGER"
        },
        "incidents": {
            "description": "TEXT",
            "evidence_files": "TEXT",
            "suspect_process_id": "INTEGER",
            "closed_at": "TEXT"
        }
    }

    # Migrate existing tables first.
    with engine.begin() as connection:

        inspector = inspect(connection)

        for table_name, columns in migrations.items():

            if not inspector.has_table(table_name):
                continue

            existing_columns = {
                column["name"]
                for column in inspector.get_columns(table_name)
            }

            for column_name, column_type in columns.items():

                if column_name not in existing_columns:

                    connection.execute(
                        text(
                            f'ALTER TABLE "{table_name}" '
                            f'ADD COLUMN "{column_name}" {column_type}'
                        )
                    )

                    print(
                        f"Added column: "
                        f"{table_name}.{column_name}"
                    )

    # Create any missing tables, including system_metrics.
    Base.metadata.create_all(bind=engine)

    print("Database initialized successfully.")
    print(f"Database location: {DATABASE_PATH}")


# --------------------------------------------------
# DATABASE SESSION DEPENDENCY
# --------------------------------------------------

def get_db():
    """
    Provide a database session and close it afterwards.
    Useful for FastAPI endpoints.
    """

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()
