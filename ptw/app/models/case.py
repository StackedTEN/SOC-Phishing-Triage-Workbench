"""SQLAlchemy ORM models."""
from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import Any
from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import JSON


class Base(DeclarativeBase):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_case_id() -> str:
    short = uuid.uuid4().hex[:6].upper()
    return f"PTW-{datetime.now(timezone.utc).year}-{short}"


class TriageCase(Base):
    __tablename__ = "triage_cases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True,
                                     default=lambda: str(uuid.uuid4()))
    case_id: Mapped[str] = mapped_column(String(20), unique=True, nullable=False,
                                          default=_new_case_id)
    ingest_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                        nullable=False, default=_utcnow)
    source_type: Mapped[str] = mapped_column(String(20), nullable=False)
    original_filename: Mapped[str | None] = mapped_column(String(128), nullable=True)
    storage_path: Mapped[str | None] = mapped_column(String(256), nullable=True)

    parsed_from: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed_reply_to: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed_return_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed_to: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed_cc: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed_subject: Mapped[str | None] = mapped_column(Text, nullable=True)
    parsed_date: Mapped[str | None] = mapped_column(String(64), nullable=True)
    parsed_message_id: Mapped[str | None] = mapped_column(Text, nullable=True)

    spf_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dkim_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dmarc_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dkim_signature_present: Mapped[bool] = mapped_column(default=False)

    received_hops: Mapped[list[Any]] = mapped_column(JSON, default=list)
    urls: Mapped[list[Any]] = mapped_column(JSON, default=list)
    attachments: Mapped[list[Any]] = mapped_column(JSON, default=list)

    body_text_preview: Mapped[str | None] = mapped_column(Text, nullable=True)
    body_html_sanitized: Mapped[str | None] = mapped_column(Text, nullable=True)

    score: Mapped[int] = mapped_column(Integer, default=0)
    verdict: Mapped[str] = mapped_column(String(32), default="unknown")
    findings: Mapped[list[Any]] = mapped_column(JSON, default=list)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:
        return f"<TriageCase {self.case_id} score={self.score} verdict={self.verdict}>"


class KnownSenderDomain(Base):
    __tablename__ = "known_sender_domains"

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                  nullable=False, default=_utcnow)
    seen_count: Mapped[int] = mapped_column(Integer, default=1)


class EnrichmentRequest(Base):
    """Audit record for every analyst-confirmed threat intel lookup."""
    __tablename__ = "enrichment_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True,
                                     default=lambda: str(uuid.uuid4()))
    case_id: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(20), nullable=False)
    indicator_value: Mapped[str] = mapped_column(Text, nullable=False)
    service: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="submitted")
    submitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                                    nullable=False, default=_utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    result_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_permalink: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    submitted_by: Mapped[str] = mapped_column(String(64), default="analyst")
