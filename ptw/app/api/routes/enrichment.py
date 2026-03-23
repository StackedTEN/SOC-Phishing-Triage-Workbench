"""Optional threat intel enrichment routes — human-in-the-loop only."""
from __future__ import annotations
from typing import Annotated
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.core.logging import get_logger
from app.models.case import EnrichmentRequest
from app.repositories.case_repository import CaseRepository
from app.services.enrichment_service import get_enrichment_config, run_enrichment
from app.services.scoring import VERDICT_LABELS

logger = get_logger(__name__)
router = APIRouter()
templates = Jinja2Templates(directory="app/templates")
DbSession = Annotated[AsyncSession, Depends(get_db)]


def _extract_iocs(case) -> list[dict]:
    iocs: list[dict] = []
    for u in (case.urls or []):
        url = u.get("url") if isinstance(u, dict) else u
        if url and str(url).startswith(("http://", "https://")):
            iocs.append({"type": "url", "value": url,
                         "label": str(url)[:80] + ("…" if len(str(url)) > 80 else ""),
                         "supported_by": ["virustotal", "urlscan"]})
    for a in (case.attachments or []):
        hashes = a.get("hashes", {}) if isinstance(a, dict) else {}
        fn = a.get("filename", "?") if isinstance(a, dict) else "?"
        if sha256 := hashes.get("sha256"):
            iocs.append({"type": "hash_sha256", "value": sha256,
                         "label": f"sha256:{sha256[:16]}… ({fn})",
                         "supported_by": ["virustotal"]})
    if case.parsed_from:
        from app.utils.url_utils import extract_domain
        domain = extract_domain(case.parsed_from)
        if domain:
            iocs.append({"type": "domain", "value": domain,
                         "label": f"domain:{domain}", "supported_by": ["virustotal"]})
    return iocs


@router.get("/cases/{case_id}/enrich", response_class=HTMLResponse)
async def enrichment_panel(request: Request, case_id: str, session: DbSession):
    repo = CaseRepository(session)
    case = await repo.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    from sqlalchemy import select
    from app.core.database import get_session_factory
    results = []
    try:
        stmt = select(EnrichmentRequest).where(
            EnrichmentRequest.case_id == case.case_id
        ).order_by(EnrichmentRequest.submitted_at.desc())
        results = (await session.execute(stmt)).scalars().all()
    except Exception:
        pass
    verdict_label = VERDICT_LABELS.get(case.verdict, case.verdict)
    return templates.TemplateResponse(request, "enrichment.html", {
        "case": case, "verdict_label": verdict_label,
        "iocs": _extract_iocs(case), "config": get_enrichment_config(),
        "past_results": results,
    })


@router.post("/cases/{case_id}/enrich", response_class=HTMLResponse)
async def submit_enrichment(request: Request, case_id: str, session: DbSession,
                             service: str = Form(...),
                             analyst_confirmed: str = Form(default=""),
                             indicator: list[str] = Form(default=[])):
    # Gate 1 — analyst must confirm
    if analyst_confirmed.strip().lower() not in ("yes", "true", "1", "on"):
        return templates.TemplateResponse(request, "partials/enrich_error.html",
            {"error": "Submission cancelled: confirmation not checked.", "case_id": case_id},
            status_code=400)
    if not indicator:
        return templates.TemplateResponse(request, "partials/enrich_error.html",
            {"error": "No indicators selected.", "case_id": case_id}, status_code=400)

    repo = CaseRepository(session)
    case = await repo.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")

    completed, errors = [], []
    for raw in indicator[:20]:
        try:
            itype, ival = raw.split("|", 1)
        except ValueError:
            continue
        req = EnrichmentRequest(case_id=case.case_id, indicator_type=itype.strip(),
                                 indicator_value=ival.strip(), service=service)
        session.add(req)
        await session.flush()
        try:
            result = await run_enrichment(itype.strip(), ival.strip(), service)
            from datetime import datetime, timezone
            req.status = "complete"
            req.completed_at = datetime.now(timezone.utc)
            req.result_summary = result.get("summary", "")
            req.result_permalink = result.get("permalink")
            req.result = {k: v for k, v in result.items() if k != "raw"}
            completed.append(req)
        except Exception as e:
            req.status = "error"
            req.error_detail = str(e)[:300]
            errors.append(f"{ival[:40]}: {str(e)[:80]}")
    await session.commit()

    from sqlalchemy import select
    stmt = select(EnrichmentRequest).where(
        EnrichmentRequest.case_id == case.case_id
    ).order_by(EnrichmentRequest.submitted_at.desc())
    all_results = (await session.execute(stmt)).scalars().all()
    return templates.TemplateResponse(request, "partials/enrich_results.html",
        {"results": all_results, "case": case,
         "just_submitted": len(completed), "errors": errors})
