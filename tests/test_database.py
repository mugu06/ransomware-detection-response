from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

import app.database.db as database


def test_init_db_adds_missing_columns_and_preserves_records(monkeypatch):
    test_engine = create_engine("sqlite://")

    with test_engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE processes (id INTEGER PRIMARY KEY, pid INTEGER)"
        ))
        connection.execute(text(
            "INSERT INTO processes (id, pid) VALUES (1, 1234)"
        ))

    monkeypatch.setattr(database, "engine", test_engine)

    database.init_db()

    inspector = inspect(test_engine)
    columns = {column["name"] for column in inspector.get_columns("processes")}

    assert "executable_path" in columns
    assert "parent_pid" in columns
    assert "disk_write_bytes" in columns

    with test_engine.connect() as connection:
        record = connection.execute(
            text("SELECT id, pid FROM processes WHERE id = 1")
        ).one()

    assert record == (1, 1234)
    assert inspector.has_table("system_metrics")

    test_engine.dispose()


def test_get_db_closes_session(monkeypatch):
    class FakeSession:
        closed = False

        def close(self):
            self.closed = True

    session = FakeSession()
    monkeypatch.setattr(database, "SessionLocal", lambda: session)

    generator = database.get_db()

    assert next(generator) is session

    try:
        next(generator)
    except StopIteration:
        pass

    assert session.closed is True
