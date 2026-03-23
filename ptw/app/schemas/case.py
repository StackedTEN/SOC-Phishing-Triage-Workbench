"""Pydantic v2 schemas for the phishing triage domain."""
from __future__ import annotations
from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator


class AttachmentMeta(BaseModel):
    filename: str
    content_type: str
    size_bytes: int
    hashes: dict[str, str] = Field(default_factory=dict)
    extension: str = ""
    is_suspicious_extension: bool = False
    is_macro_enabled: bool = False
    is_executable: bool = False
    is_archive: bool = False


class ExtractedURL(BaseModel):
    url: str
    display_text: str = ""
    source: Literal["text", "html", "header"] = "text"
    is_shortened: bool = False
    is_raw_ip: bool = False
    scheme: str = ""
    host: str = ""
    has_anchor_mismatch: bool = False
    anchor_mismatch_detail: str = ""


class AuthResults(BaseModel):
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    raw: str = ""


class Finding(BaseModel):
    finding_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    score_delta: int
    evidence: str
    explanation: str

    @property
    def severity_order(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(self.severity, 5)


class ParsedEmail(BaseModel):
    raw_from: str = ""
    from_display_name: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    to: str = ""
    cc: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    auth_results: AuthResults = Field(default_factory=AuthResults)
    dkim_signature_present: bool = False
    received_hops: list[str] = Field(default_factory=list)
    urls: list[ExtractedURL] = Field(default_factory=list)
    attachments: list[AttachmentMeta] = Field(default_factory=list)
    body_text: str = ""
    body_html: str = ""
    body_html_sanitized: str = ""


class CaseCreate(BaseModel):
    source_type: Literal["upload", "paste"]
    original_filename: str | None = None
    storage_path: str | None = None
    parsed: ParsedEmail
    findings: list[Finding]
    score: int
    verdict: str


class CaseNoteUpdate(BaseModel):
    notes: str = Field(max_length=10000)

    @field_validator("notes")
    @classmethod
    def strip_notes(cls, v: str) -> str:
        return v.strip()


class CaseSummary(BaseModel):
    id: str
    case_id: str
    ingest_timestamp: datetime
    source_type: str
    original_filename: str | None
    parsed_from: str | None
    parsed_subject: str | None
    score: int
    verdict: str
    model_config = {"from_attributes": True}


class CaseDetail(BaseModel):
    id: str
    case_id: str
    ingest_timestamp: datetime
    source_type: str
    original_filename: str | None
    parsed_from: str | None
    parsed_reply_to: str | None
    parsed_return_path: str | None
    parsed_to: str | None
    parsed_cc: str | None
    parsed_subject: str | None
    parsed_date: str | None
    parsed_message_id: str | None
    spf_result: str | None
    dkim_result: str | None
    dmarc_result: str | None
    dkim_signature_present: bool
    received_hops: list[Any]
    urls: list[Any]
    attachments: list[Any]
    body_text_preview: str | None
    body_html_sanitized: str | None
    score: int
    verdict: str
    findings: list[Any]
    analyst_notes: str | None
    model_config = {"from_attributes": True}
