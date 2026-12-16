
from datetime import datetime

from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    Text,
    Index
)

from sqlalchemy.orm import declarative_base


Base = declarative_base()


def current_timestamp():
    return datetime.now().isoformat()


# ==================================================
# 1. FILE EVENTS TABLE
# ==================================================

class FileEvent(Base):

    __tablename__ = "file_events"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    event_type = Column(
        String,
        nullable=False
    )

    file_path = Column(
        String,
        nullable=False
    )

    # Useful for rename and move events.
    old_path = Column(
        String,
        nullable=True
    )

    new_path = Column(
        String,
        nullable=True
    )

    file_extension = Column(
        String,
        nullable=True
    )

    file_size = Column(
        Integer,
        nullable=True
    )

    # Entropy value from 0 to 8.
    entropy = Column(
        Float,
        default=0.0
    )

    # Optional process reference.
    process_id = Column(
        Integer,
        nullable=True
    )

    timestamp = Column(
        String,
        default=current_timestamp,
        nullable=False
    )

    __table_args__ = (
        Index("ix_file_events_timestamp", "timestamp"),
        Index("ix_file_events_type", "event_type"),
    )


# ==================================================
# 2. PROCESSES TABLE
# ==================================================

class Process(Base):

    __tablename__ = "processes"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    pid = Column(
        Integer,
        nullable=False
    )

    name = Column(
        String,
        nullable=True
    )

    executable_path = Column(
        String,
        nullable=True
    )

    parent_pid = Column(
        Integer,
        nullable=True
    )

    parent_name = Column(
        String,
        nullable=True
    )

    cpu_percent = Column(
        Float,
        default=0.0
    )

    memory_percent = Column(
        Float,
        default=0.0
    )
    
    memory_rss = Column(
        Integer,
        nullable=True
    )

    disk_write_bytes = Column(
        Integer,
        nullable=True,
        default=0
    )

    timestamp = Column(
        String,
        default=current_timestamp,
        nullable=True
    )

    __table_args__ = (
        Index("ix_processes_pid", "pid"),
        Index("ix_processes_timestamp", "timestamp"),
    )


# ==================================================
# 3. THREAT SCORES TABLE
# ==================================================

class ThreatScore(Base):

    __tablename__ = "scores"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    score = Column(
        Integer,
        nullable=False
    )

    level = Column(
        String,
        nullable=False
    )

    modifications = Column(
        Integer,
        default=0
    )

    renames = Column(
        Integer,
        default=0
    )

    entropy = Column(
        Float,
        default=0.0
    )

    cpu_spike = Column(
        Float,
        default=0.0
    )

    unknown_process = Column(
        Integer,
        default=0
    )

    # Store additional detection details as JSON text.
    signals = Column(Text, nullable=True)

    timestamp = Column(String, default=current_timestamp, nullable=False)

    __table_args__ = (Index("ix_scores_timestamp", "timestamp"),)


# ==================================================
# 4. ALERTS TABLE
# ==================================================

class Alert(Base):

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)

    timestamp = Column(String, default=current_timestamp, nullable=False)

    level = Column(String, nullable=False)

    score = Column(Integer, nullable=False)

    message = Column(Text, nullable=False)

    status = Column(String, default="OPEN", nullable=True)

    incident_id = Column(Integer, nullable=True)


# ==================================================
# 5. INCIDENTS TABLE
# ==================================================

class Incident(Base):

    __tablename__ = "incidents"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    timestamp = Column(
        String,
        default=current_timestamp,
        nullable=False
    )

    level = Column(
        String,
        nullable=False
    )

    score = Column(
        Integer,
        nullable=False
    )

    modifications = Column(
        Integer,
        default=0
    )

    renames = Column(
        Integer,
        default=0
    )

    description = Column(
        Text,
        nullable=True
    )

    # JSON array of evidence file paths.
    evidence_files = Column(
        Text,
        nullable=True
    )

    suspect_process_id = Column(
        Integer,
        nullable=True
    )

    status = Column(
        String,
        default="OPEN",
        nullable=False
    )

    closed_at = Column(
        String,
        nullable=True
    )

    __table_args__ = (
        Index("ix_incidents_timestamp", "timestamp"),
        Index("ix_incidents_status", "status"),
    )

# ==================================================
# 6. SYSTEM METRICS TABLE
# ==================================================

class SystemMetric(Base):

    __tablename__ = "system_metrics"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    # Overall CPU usage of the computer (0–100%).
    cpu_percent = Column(
        Float,
        nullable=False,
        default=0.0
    )

    timestamp = Column(
        String,
        default=current_timestamp,
        nullable=False
    )

    __table_args__ = (
        Index("ix_system_metrics_timestamp", "timestamp"),
    )
