"""Case ingestion routes — .eml upload, raw paste, detached attachments, notes."""
from __future__ import annotations

import pathlib
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_db
from app.core.logging import get_logger
from app.core.security import hash_bytes, sanitize_filename, validate_upload_size
from app.repositories.case_repository import CaseRepository
from app.schemas.case import CaseNoteUpdate
from app.services.triage_service import ingest_email_upload, ingest_raw_paste

logger = get_logger(__name__)
router = APIRouter()
DbSession = Annotated[AsyncSession, Depends(get_db)]

# Allowed extensions for detached attachment uploads (for hash/metadata analysis only)
_ATTACHMENT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB per attachment
_ATTACHMENT_MAX_COUNT = 5


@router.post("/cases/upload-email")
async def upload_email(
    request: Request,
    session: DbSession,
    email_file: UploadFile = File(...),
    attachments: list[UploadFile] = File(default=[]),
):
    """Accept a .eml file upload and optional detached attachments for triage.

    Detached attachments are hashed and their metadata is recorded alongside
    the case — they are never executed or opened.
    """
    settings = get_settings()

    # --- .eml validation ---
    filename = email_file.filename or ""
    ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
    if filename and ext not in settings.allowed_email_extensions:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext}'. Only .eml files accepted.",
        )

    content = await email_file.read()
    try:
        validate_upload_size(len(content))
    except ValueError as e:
        raise HTTPException(status_code=413, detail=str(e))
    if not content.strip():
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    # --- Detached attachment processing ---
    attachment_meta = await _process_detached_attachments(attachments)

    try:
        case = await ingest_email_upload(
            session=session,
            file_bytes=content,
            original_filename=filename or None,
            extra_attachments=attachment_meta,
        )
    except Exception as e:
        logger.error("upload_ingest_failed", error=str(e))
        raise HTTPException(status_code=500, detail="Failed to process email.")

    return RedirectResponse(url=f"/cases/{case.case_id}", status_code=303)


@router.post("/cases/submit-raw")
async def submit_raw(
    request: Request,
    session: DbSession,
    raw_headers: str = Form(default=""),
    raw_body: str = Form(default=""),
    raw_full: str = Form(default=""),
    attachments: list[UploadFile] = File(default=[]),
):
    """Accept raw email content pasted by an analyst.

    Optionally accepts detached attachment files for hashing and
    metadata analysis alongside the raw paste.
    """
    if not raw_headers.strip() and not raw_body.strip() and not raw_full.strip():
        raise HTTPException(status_code=400, detail="No email content provided.")
    if len(raw_headers) + len(raw_body) + len(raw_full) > 600_000:
        raise HTTPException(status_code=413, detail="Content too large (max 600 KB).")

    attachment_meta = await _process_detached_attachments(attachments)

    try:
        case = await ingest_raw_paste(
            session=session,
            raw_headers=raw_headers,
            raw_body=raw_body,
            raw_full=raw_full,
            extra_attachments=attachment_meta,
        )
    except Exception as e:
        logger.error("raw_paste_failed", error=str(e))
        raise HTTPException(status_code=500, detail="Failed to process email content.")

    return RedirectResponse(url=f"/cases/{case.case_id}", status_code=303)


@router.post("/cases/{case_id}/notes")
async def update_notes(
    request: Request,
    case_id: str,
    session: DbSession,
    notes: str = Form(default=""),
):
    """Update analyst notes on a case."""
    try:
        validated = CaseNoteUpdate(notes=notes)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid notes content.")
    repo = CaseRepository(session)
    case = await repo.update_notes(case_id, validated.notes)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    return RedirectResponse(url=f"/cases/{case.case_id}#notes", status_code=303)


@router.get("/api/cases")
async def api_list_cases(session: DbSession, limit: int = 50, offset: int = 0):
    """JSON list of recent cases."""
    repo = CaseRepository(session)
    cases, total = await repo.list_cases(limit=min(limit, 200), offset=offset)
    return {
        "total": total,
        "cases": [
            {
                "id": c.id,
                "case_id": c.case_id,
                "ingest_timestamp": c.ingest_timestamp.isoformat(),
                "source_type": c.source_type,
                "parsed_from": c.parsed_from,
                "parsed_subject": c.parsed_subject,
                "score": c.score,
                "verdict": c.verdict,
            }
            for c in cases
        ],
    }


@router.get("/api/cases/{case_id}")
async def api_case_detail(case_id: str, session: DbSession):
    """JSON detail for a specific case."""
    repo = CaseRepository(session)
    case = await repo.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    from app.schemas.case import CaseDetail
    return CaseDetail.model_validate(case)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

async def _process_detached_attachments(
    uploads: list[UploadFile],
) -> list[dict]:
    """Hash and extract metadata from detached attachment uploads.

    Attachments are NEVER executed or stored for detonation.
    Only filename (sanitized), content-type, size, and cryptographic
    hashes are recorded.

    Returns a list of attachment metadata dicts compatible with
    AttachmentMeta.model_dump() format.
    """
    from app.services.email_parser import ARCHIVE_EXTS, EXECUTABLE_EXTS, MACRO_EXTS

    if not uploads:
        return []

    # Enforce count limit before reading any content
    if len(uploads) > _ATTACHMENT_MAX_COUNT:
        raise HTTPException(
            status_code=400,
            detail=f"Too many attachments (max {_ATTACHMENT_MAX_COUNT}).",
        )

    results: list[dict] = []
    for upload in uploads:
        raw_name = upload.filename or "unnamed"
        safe_name = sanitize_filename(raw_name) or "unnamed_attachment"
        content_type = upload.content_type or "application/octet-stream"

        data = await upload.read()
        size = len(data)

        if size > _ATTACHMENT_MAX_BYTES:
            logger.warning(
                "detached_attachment_oversized",
                filename=safe_name,
                size=size,
                max=_ATTACHMENT_MAX_BYTES,
            )
            raise HTTPException(
                status_code=413,
                detail=f"Attachment '{safe_name}' exceeds 10 MB limit.",
            )

        ext = pathlib.Path(safe_name).suffix.lower()
        hashes = hash_bytes(data) if data else {}

        results.append(
            {
                "filename": safe_name,
                "content_type": content_type,
                "size_bytes": size,
                "hashes": hashes,
                "extension": ext,
                "is_executable": ext in EXECUTABLE_EXTS,
                "is_macro_enabled": ext in MACRO_EXTS,
                "is_archive": ext in ARCHIVE_EXTS,
                "is_suspicious_extension": ext in EXECUTABLE_EXTS or ext in MACRO_EXTS,
                "source": "detached_upload",
            }
        )
        logger.info(
            "detached_attachment_processed",
            filename=safe_name,
            size=size,
            sha256=hashes.get("sha256", "")[:16],
        )

    return results
