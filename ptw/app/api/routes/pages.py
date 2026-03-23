"""Page rendering routes — home, case list, case detail."""
from __future__ import annotations
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.repositories.case_repository import CaseRepository
from app.services.scoring import VERDICT_LABELS

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")
DbSession = Annotated[AsyncSession, Depends(get_db)]

_BADGE = {
    "likely_phishing": "badge-red",
    "suspicious": "badge-amber",
    "low_concern": "badge-green",
}


@router.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(request, "index.html", {})


@router.get("/cases", response_class=HTMLResponse)
async def list_cases(request: Request, session: DbSession,
                     page: int = 1, verdict: str | None = None):
    page = max(1, page)
    limit = 20
    offset = (page - 1) * limit
    repo = CaseRepository(session)
    cases, total = await repo.list_cases(limit=limit, offset=offset,
                                          verdict_filter=verdict or None)
    total_pages = max(1, -(-total // limit))
    enriched = [{"obj": c, "badge_class": _BADGE.get(c.verdict, "badge-gray")}
                for c in cases]
    return templates.TemplateResponse(request, "cases_list.html", {
        "cases": enriched, "total": total, "page": page,
        "total_pages": total_pages, "verdict_filter": verdict or "", "limit": limit,
    })


@router.get("/cases/{case_id}", response_class=HTMLResponse)
async def case_detail(request: Request, case_id: str, session: DbSession):
    repo = CaseRepository(session)
    case = await repo.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    badge_class = _BADGE.get(case.verdict, "badge-gray")
    verdict_label = VERDICT_LABELS.get(case.verdict, case.verdict.replace("_", " ").title())
    return templates.TemplateResponse(request, "case_detail.html", {
        "case": case, "badge_class": badge_class, "verdict_label": verdict_label,
    })
