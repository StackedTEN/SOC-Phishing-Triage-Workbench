"""Async SQLAlchemy engine and session factory."""
from __future__ import annotations
from collections.abc import AsyncGenerator
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)
_engine = None
_factory = None


def get_engine():
    global _engine
    if _engine is None:
        s = get_settings()
        s.ensure_dirs()
        _engine = create_async_engine(s.database_url, echo=False,
                                       connect_args={"check_same_thread": False})
    return _engine


def get_session_factory():
    global _factory
    if _factory is None:
        _factory = async_sessionmaker(get_engine(), class_=AsyncSession, expire_on_commit=False)
    return _factory


async def init_db() -> None:
    from app.models.case import Base
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("database_initialized")


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
