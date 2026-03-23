"""Integration tests for case list and detail routes."""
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


@pytest_asyncio.fixture
async def seeded_case_id(client):
    raw = (SAMPLES / "credential_phish.eml").read_bytes()
    r = await client.post("/cases/upload-email",
        files={"email_file": ("phish.eml", raw, "message/rfc822")},
        follow_redirects=True)
    assert r.status_code == 200
    url = str(r.url)
    return url.rstrip("/").split("/")[-1]


class TestHomeAndList:
    async def test_home_renders(self, client):
        r = await client.get("/")
        assert r.status_code == 200
        assert b"Phishing Triage" in r.content

    async def test_home_has_form(self, client):
        r = await client.get("/")
        assert b"upload-email" in r.content or b"email_file" in r.content

    async def test_cases_list_renders(self, client):
        r = await client.get("/cases")
        assert r.status_code == 200
        assert b"Triage Cases" in r.content

    async def test_cases_filter_by_verdict(self, client):
        r = await client.get("/cases?verdict=likely_phishing")
        assert r.status_code == 200

    async def test_missing_case_404(self, client):
        r = await client.get("/cases/NONEXISTENT-CASE", follow_redirects=False)
        assert r.status_code == 404


class TestCaseDetail:
    async def test_detail_renders(self, client, seeded_case_id):
        r = await client.get(f"/cases/{seeded_case_id}")
        assert r.status_code == 200
        assert b"PTW-" in r.content

    async def test_detail_has_metadata(self, client, seeded_case_id):
        r = await client.get(f"/cases/{seeded_case_id}")
        assert r.status_code == 200
        assert b"SPF" in r.content
        assert b"DKIM" in r.content

    async def test_detail_has_findings(self, client, seeded_case_id):
        r = await client.get(f"/cases/{seeded_case_id}")
        assert r.status_code == 200
        assert b"Findings" in r.content

    async def test_api_list(self, client):
        r = await client.get("/api/cases")
        assert r.status_code == 200
        data = r.json()
        assert "cases" in data and "total" in data

    async def test_api_detail(self, client, seeded_case_id):
        r = await client.get(f"/api/cases/{seeded_case_id}")
        assert r.status_code == 200
        data = r.json()
        assert "case_id" in data and "score" in data and "verdict" in data

    async def test_api_missing_404(self, client):
        r = await client.get("/api/cases/GHOST")
        assert r.status_code == 404
