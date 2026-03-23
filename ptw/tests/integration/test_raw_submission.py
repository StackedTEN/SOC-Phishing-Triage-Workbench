"""Integration tests for raw paste submission flow."""
from __future__ import annotations
from pathlib import Path
import pytest, pytest_asyncio
from httpx import ASGITransport, AsyncClient

SAMPLES = Path(__file__).parent.parent.parent / "sample_data"


@pytest_asyncio.fixture
async def client():
    from app.core.database import init_db
    from app.main import app
    await init_db()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


class TestRawSubmission:
    async def test_full_email_paste(self, client):
        raw = (SAMPLES / "reply_to_mismatch.eml").read_text(errors="replace")
        r = await client.post("/cases/submit-raw",
            data={"raw_full": raw, "raw_headers": "", "raw_body": ""},
            follow_redirects=True)
        assert r.status_code == 200
        assert b"PTW-" in r.content

    async def test_headers_and_body_paste(self, client):
        r = await client.post("/cases/submit-raw",
            data={
                "raw_headers": "From: attacker@evil.xyz\nTo: victim@corp.com\nSubject: Click!",
                "raw_body": "Verify your account credentials immediately. Urgent action required.",
                "raw_full": "",
            },
            follow_redirects=True)
        assert r.status_code == 200
        assert b"PTW-" in r.content

    async def test_empty_rejected(self, client):
        r = await client.post("/cases/submit-raw",
            data={"raw_headers": "", "raw_body": "", "raw_full": ""},
            follow_redirects=False)
        assert r.status_code == 400

    async def test_oversized_rejected(self, client):
        r = await client.post("/cases/submit-raw",
            data={"raw_full": "x" * 700_000, "raw_headers": "", "raw_body": ""},
            follow_redirects=False)
        assert r.status_code == 413

    async def test_auth_failures_sample(self, client):
        raw = (SAMPLES / "auth_failures.eml").read_text(errors="replace")
        r = await client.post("/cases/submit-raw",
            data={"raw_full": raw, "raw_headers": "", "raw_body": ""},
            follow_redirects=True)
        assert r.status_code == 200
        assert b"FAIL" in r.content or b"fail" in r.content
