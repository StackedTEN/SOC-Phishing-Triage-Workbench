"""Case repository."""
from __future__ import annotations
from typing import Sequence
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.logging import get_logger
from app.models.case import TriageCase
from app.repositories.domain_repository import DomainRepository
from app.schemas.case import CaseCreate

logger = get_logger(__name__)


class CaseRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self._domains = DomainRepository(session)

    async def create_case(self, payload: CaseCreate) -> TriageCase:
        p = payload.parsed
        case = TriageCase(
            source_type=payload.source_type,
            original_filename=payload.original_filename,
            storage_path=payload.storage_path,
            parsed_from=p.raw_from or p.from_address,
            parsed_reply_to=p.reply_to,
            parsed_return_path=p.return_path,
            parsed_to=p.to, parsed_cc=p.cc,
            parsed_subject=p.subject,
            parsed_date=p.date,
            parsed_message_id=p.message_id,
            spf_result=p.auth_results.spf,
            dkim_result=p.auth_results.dkim,
            dmarc_result=p.auth_results.dmarc,
            dkim_signature_present=p.dkim_signature_present,
            received_hops=p.received_hops,
            urls=[u.model_dump() for u in p.urls],
            attachments=[a.model_dump() for a in p.attachments],
            body_text_preview=p.body_text[:2000] if p.body_text else None,
            body_html_sanitized=p.body_html_sanitized[:50000] if p.body_html_sanitized else None,
            score=payload.score, verdict=payload.verdict,
            findings=[f.model_dump() for f in payload.findings],
        )
        self.session.add(case)
        await self.session.flush()
        await self.session.refresh(case)
        logger.info("case_created", case_id=case.case_id, score=case.score, verdict=case.verdict)
        return case

    async def get_by_id(self, case_id: str) -> TriageCase | None:
        stmt = select(TriageCase).where(
            (TriageCase.id == case_id) | (TriageCase.case_id == case_id))
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_cases(self, limit: int = 50, offset: int = 0,
                          verdict_filter: str | None = None) -> tuple[Sequence[TriageCase], int]:
        q = select(TriageCase)
        if verdict_filter:
            q = q.where(TriageCase.verdict == verdict_filter)
        q = q.order_by(TriageCase.ingest_timestamp.desc()).limit(limit).offset(offset)
        count_q = select(func.count()).select_from(TriageCase)
        if verdict_filter:
            count_q = count_q.where(TriageCase.verdict == verdict_filter)
        rows = (await self.session.execute(q)).scalars().all()
        total = (await self.session.execute(count_q)).scalar_one()
        return rows, total

    async def update_notes(self, case_id: str, notes: str) -> TriageCase | None:
        case = await self.get_by_id(case_id)
        if not case:
            return None
        case.analyst_notes = notes
        await self.session.flush()
        await self.session.refresh(case)
        return case

    async def get_known_domains(self) -> set[str]:
        return await self._domains.get_all_known_domains()

    async def record_sender_domain(self, domain: str) -> None:
        await self._domains.record_domain(domain)
