"""Export routes — markdown and HTML report downloads."""
from __future__ import annotations
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.repositories.case_repository import CaseRepository
from app.services.report_generator import generate_html_report, generate_markdown_report

router = APIRouter()
DbSession = Annotated[AsyncSession, Depends(get_db)]


@router.get("/cases/{case_id}/export/markdown")
async def export_markdown(case_id: str, session: DbSession):
    repo = CaseRepository(session)
    case = await repo.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    md = generate_markdown_report(case)
    return PlainTextResponse(content=md, headers={
        "Content-Disposition": f'attachment; filename="report-{case.case_id}.md"',
        "Content-Type": "text/markdown; charset=utf-8",
    })


@router.get("/cases/{case_id}/export/html")
async def export_html(case_id: str, session: DbSession):
    repo = CaseRepository(session)
    case = await repo.get_by_id(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    html = generate_html_report(case)
    return HTMLResponse(content=html, headers={
        "Content-Disposition": f'attachment; filename="report-{case.case_id}.html"',
    })
