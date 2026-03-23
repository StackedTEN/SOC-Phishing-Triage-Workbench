"""Triage orchestration — parse → detect → score → persist."""
from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import generate_safe_storage_name
from app.models.case import TriageCase
from app.repositories.case_repository import CaseRepository
from app.schemas.case import CaseCreate
from app.services.email_parser import parse_email_bytes, parse_email_string, parse_headers_and_body
from app.services.phishing_detector import run_all_rules
from app.services.scoring import calculate_score
from app.utils.file_utils import save_upload_safely

logger = get_logger(__name__)


async def ingest_email_upload(
    session: AsyncSession,
    file_bytes: bytes,
    original_filename: str | None,
    extra_attachments: list[dict[str, Any]] | None = None,
) -> TriageCase:
    """Parse a .eml upload, run detection, persist as a case.

    Args:
        extra_attachments: Optional list of pre-processed attachment metadata
            dicts from detached attachment uploads. These are merged with
            attachments parsed from the .eml body.
    """
    settings = get_settings()
    repo = CaseRepository(session)

    storage_name = generate_safe_storage_name(original_filename, ".eml")
    storage_path = await save_upload_safely(
        content=file_bytes,
        original_filename=original_filename,
        storage_filename=storage_name,
        upload_dir=settings.upload_dir,
    )

    parsed = parse_email_bytes(file_bytes)

    # Merge any detached attachments into the parsed result
    if extra_attachments:
        from app.schemas.case import AttachmentMeta
        seen_names = {a.filename for a in parsed.attachments}
        for att_dict in extra_attachments:
            if att_dict["filename"] not in seen_names:
                parsed.attachments.append(AttachmentMeta(**{
                    k: v for k, v in att_dict.items() if k != "source"
                }))
                seen_names.add(att_dict["filename"])

    logger.info(
        "email_parsed",
        from_domain=parsed.from_domain,
        urls=len(parsed.urls),
        attachments=len(parsed.attachments),
        detached=len(extra_attachments or []),
    )

    known_domains = await repo.get_known_domains()
    findings = run_all_rules(parsed, known_domains)
    scoring = calculate_score(findings)

    if parsed.from_domain:
        await repo.record_sender_domain(parsed.from_domain)

    case = await repo.create_case(
        CaseCreate(
            source_type="upload",
            original_filename=original_filename,
            storage_path=str(storage_path),
            parsed=parsed,
            findings=scoring.findings,
            score=scoring.total_score,
            verdict=scoring.verdict,
        )
    )
    return case


async def ingest_raw_paste(
    session: AsyncSession,
    raw_headers: str,
    raw_body: str,
    raw_full: str,
    extra_attachments: list[dict[str, Any]] | None = None,
) -> TriageCase:
    """Parse pasted raw email content, run detection, persist as a case."""
    repo = CaseRepository(session)

    if raw_full.strip():
        parsed = parse_email_string(raw_full)
    elif raw_headers.strip() or raw_body.strip():
        parsed = parse_headers_and_body(raw_headers, raw_body)
    else:
        from app.schemas.case import ParsedEmail
        parsed = ParsedEmail()

    # Merge detached attachments
    if extra_attachments:
        from app.schemas.case import AttachmentMeta
        seen_names = {a.filename for a in parsed.attachments}
        for att_dict in extra_attachments:
            if att_dict["filename"] not in seen_names:
                parsed.attachments.append(AttachmentMeta(**{
                    k: v for k, v in att_dict.items() if k != "source"
                }))
                seen_names.add(att_dict["filename"])

    logger.info(
        "raw_paste_parsed",
        from_domain=parsed.from_domain,
        urls=len(parsed.urls),
        attachments=len(parsed.attachments),
        detached=len(extra_attachments or []),
    )

    known_domains = await repo.get_known_domains()
    findings = run_all_rules(parsed, known_domains)
    scoring = calculate_score(findings)

    if parsed.from_domain:
        await repo.record_sender_domain(parsed.from_domain)

    case = await repo.create_case(
        CaseCreate(
            source_type="paste",
            original_filename=None,
            storage_path=None,
            parsed=parsed,
            findings=scoring.findings,
            score=scoring.total_score,
            verdict=scoring.verdict,
        )
    )
    return case
