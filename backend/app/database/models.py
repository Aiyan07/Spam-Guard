"""SQLAlchemy ORM models for SpamGuard SQLite database."""
from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import DateTime, Float, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.database.db import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    message_preview: Mapped[str] = mapped_column(String(180), nullable=False)
    prediction: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    class_id: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    spam_probability: Mapped[float] = mapped_column(Float, nullable=False)
    ham_probability: Mapped[float] = mapped_column(Float, nullable=False)
    reasons_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    categories_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    extracted_urls_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    model_version: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(24), nullable=False, default="single", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    __table_args__ = (
        Index("ix_scan_history_verdict_created_at", "verdict", "created_at"),
    )
