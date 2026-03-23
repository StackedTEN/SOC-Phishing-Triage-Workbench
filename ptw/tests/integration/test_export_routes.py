"""Integration tests for markdown and HTML export routes."""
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
async def case_id(client):
    raw = (SAMPLES / "suspicious_attachment.eml").read_bytes()
    r = await client.post("/cases/upload-email",
        files={"email_file": ("att.eml", raw, "message/rfc822")},
        follow_redirects=True)
    url = str(r.url)
    return url.rstrip("/").split("/")[-1]


class TestExports:
    async def test_markdown_export(self, client, case_id):
        r = await client.get(f"/cases/{case_id}/export/markdown")
        assert r.status_code == 200
        assert "text/markdown" in r.headers.get("content-type", "")
        assert b"# Phishing Triage Report" in r.content
        assert b"Verdict" in r.content
        assert b"Findings" in r.content

    async def test_markdown_has_metadata(self, client, case_id):
        r = await client.get(f"/cases/{case_id}/export/markdown")
        assert b"From" in r.content
        assert b"SPF" in r.content

    async def test_html_export(self, client, case_id):
        r = await client.get(f"/cases/{case_id}/export/html")
        assert r.status_code == 200
        assert "text/html" in r.headers.get("content-type", "")
        assert b"<!DOCTYPE html>" in r.content
        assert b"Phishing Triage Report" in r.content

    async def test_html_has_score(self, client, case_id):
        r = await client.get(f"/cases/{case_id}/export/html")
        assert b"/100" in r.content

    async def test_markdown_missing_case_404(self, client):
        r = await client.get("/cases/GHOST/export/markdown")
        assert r.status_code == 404

    async def test_html_missing_case_404(self, client):
        r = await client.get("/cases/GHOST/export/html")
        assert r.status_code == 404

    async def test_e2e_full_workflow(self, client):
        """Upload → score → view → export markdown → export html."""
        raw = (SAMPLES / "credential_phish.eml").read_bytes()
        r1 = await client.post("/cases/upload-email",
            files={"email_file": ("phish.eml", raw, "message/rfc822")},
            follow_redirects=True)
        assert r1.status_code == 200
        case_id = str(r1.url).rstrip("/").split("/")[-1]

        r2 = await client.get(f"/cases/{case_id}")
        assert r2.status_code == 200
        assert b"Likely Phishing" in r2.content or b"likely_phishing" in r2.content

        r3 = await client.get(f"/cases/{case_id}/export/markdown")
        assert r3.status_code == 200
        assert b"PTW-" in r3.content

        r4 = await client.get(f"/cases/{case_id}/export/html")
        assert r4.status_code == 200
        assert b"<html" in r4.content
