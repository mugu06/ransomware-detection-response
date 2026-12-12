from sqlalchemy import Column, Integer, String, Float
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class FileEvent(Base):

    __tablename__ = "file_events"

    id = Column(Integer, primary_key=True)

    event_type = Column(String)

    file_path = Column(String)

    timestamp = Column(String)

    entropy = Column(Float)


class Process(Base):

    __tablename__ = "processes"

    id = Column(Integer, primary_key=True)

    pid = Column(Integer)

    name = Column(String)


class Alert(Base):

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True)

    timestamp = Column(String)

    level = Column(String)

    score = Column(Integer)

    message = Column(String)


class Incident(Base):

    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True)

    timestamp = Column(String)

    level = Column(String)

    score = Column(Integer)

    modifications = Column(Integer)

    renames = Column(Integer)

    status = Column(String)