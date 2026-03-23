"""Unit tests for DomainRepository."""
from __future__ import annotations
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.models.case import Base
from app.repositories.domain_repository import DomainRepository


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        yield session
    await engine.dispose()


class TestDomainRepository:
    async def test_new_domain_unknown(self, db):
        repo = DomainRepository(db)
        assert await repo.is_known("never-seen.com") is False

    async def test_record_makes_known(self, db):
        repo = DomainRepository(db)
        await repo.record_domain("legit.com")
        await db.commit()
        assert await repo.is_known("legit.com") is True

    async def test_increments_count(self, db):
        repo = DomainRepository(db)
        await repo.record_domain("repeat.com")
        await repo.record_domain("repeat.com")
        await db.commit()
        rec = await repo.get_domain("repeat.com")
        assert rec is not None and rec.seen_count == 2

    async def test_get_all(self, db):
        repo = DomainRepository(db)
        for d in ["a.com", "b.com", "c.com"]:
            await repo.record_domain(d)
        await db.commit()
        known = await repo.get_all_known_domains()
        assert {"a.com", "b.com", "c.com"}.issubset(known)

    async def test_empty_domain_ignored(self, db):
        repo = DomainRepository(db)
        await repo.record_domain("")
        await db.commit()
        assert "" not in await repo.get_all_known_domains()

    async def test_get_unknown_returns_none(self, db):
        repo = DomainRepository(db)
        assert await repo.get_domain("nope.com") is None
