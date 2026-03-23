#!/usr/bin/env python3
"""Seed the database with all sample .eml files for a demo-ready state."""
from __future__ import annotations
import asyncio, sys, os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
os.environ.setdefault("APP_ENV", "development")

SAMPLE_DIR = Path(__file__).parent.parent / "sample_data"
VERDICT_ICONS = {"low_concern": "🟢", "suspicious": "🟡", "likely_phishing": "🔴"}


async def seed() -> None:
    from app.core.config import get_settings
    from app.core.database import get_session_factory, init_db
    from app.core.logging import configure_logging
    from app.services.triage_service import ingest_email_upload

    configure_logging()
    s = get_settings()
    s.ensure_dirs()
    await init_db()

    samples = sorted(SAMPLE_DIR.glob("*.eml"))
    if not samples:
        print(f"No .eml files found in {SAMPLE_DIR}")
        return

    print(f"\n🌱 Seeding {len(samples)} sample emails…\n")
    factory = get_session_factory()

    async with factory() as session:
        for eml_path in samples:
            try:
                content = eml_path.read_bytes()
                case = await ingest_email_upload(session=session, file_bytes=content,
                                                  original_filename=eml_path.name)
                await session.commit()
                icon = VERDICT_ICONS.get(case.verdict, "⚪")
                print(f"  ✓ {eml_path.name:<45} → {case.case_id}  [{icon} {case.verdict:<16} {case.score}/100]")
            except Exception as e:
                await session.rollback()
                print(f"  ✗ {eml_path.name}: {e}")

    print(f"\n✅ Done. Run `make run` → http://127.0.0.1:8000/cases\n")


if __name__ == "__main__":
    asyncio.run(seed())
