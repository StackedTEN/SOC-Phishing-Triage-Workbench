"""Domain sighting repository."""
from __future__ import annotations
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.logging import get_logger
from app.models.case import KnownSenderDomain

logger = get_logger(__name__)


class DomainRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_all_known_domains(self) -> set[str]:
        result = await self.session.execute(select(KnownSenderDomain.domain))
        return set(result.scalars().all())

    async def record_domain(self, domain: str) -> None:
        if not domain:
            return
        stmt = select(KnownSenderDomain).where(KnownSenderDomain.domain == domain)
        existing = (await self.session.execute(stmt)).scalar_one_or_none()
        if existing:
            existing.seen_count += 1
        else:
            self.session.add(KnownSenderDomain(
                domain=domain, first_seen=datetime.now(timezone.utc)))
        await self.session.flush()

    async def get_domain(self, domain: str) -> KnownSenderDomain | None:
        stmt = select(KnownSenderDomain).where(KnownSenderDomain.domain == domain)
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def is_known(self, domain: str) -> bool:
        return await self.get_domain(domain) is not None
