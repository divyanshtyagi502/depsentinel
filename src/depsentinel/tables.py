"""The database tables."""

import uuid
from datetime import datetime

from sqlalchemy import JSON, ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from depsentinel.db import Base


class Package(Base):
    __tablename__ = "packages"
    id: Mapped[int] = mapped_column(primary_key=True)
    package_name: Mapped[str] = mapped_column(String(214), unique=True)
    ecosystem: Mapped[str] = mapped_column(String(20), default="pypi")
    latest_version: Mapped[str | None] = mapped_column(String(100))
    # "metadata" is a reserved word in SQLAlchemy, so the attribute has another name.
    details: Mapped[dict | None] = mapped_column("metadata", JSON)
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    package_id: Mapped[int] = mapped_column(ForeignKey("packages.id"), index=True)
    version: Mapped[str | None] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(20), default="queued")
    started_at: Mapped[datetime] = mapped_column(server_default=func.now())
    completed_at: Mapped[datetime | None]
    model_version: Mapped[str | None] = mapped_column(String(50))
    error: Mapped[str | None] = mapped_column(Text)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), unique=True)
    risk_score: Mapped[int | None]  # empty when evidence is insufficient
    verdict: Mapped[str] = mapped_column(String(30))
    confidence: Mapped[float | None]
    explanation: Mapped[dict | None] = mapped_column(JSON)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), index=True)
    finding_type: Mapped[str] = mapped_column(String(50))
    file_path: Mapped[str] = mapped_column(Text)
    line_number: Mapped[int]
    evidence: Mapped[str] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(String(20))


class ModelPrediction(Base):
    __tablename__ = "model_predictions"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), index=True)
    model_name: Mapped[str] = mapped_column(String(50))
    prediction: Mapped[str] = mapped_column(String(20))
    probability: Mapped[float]