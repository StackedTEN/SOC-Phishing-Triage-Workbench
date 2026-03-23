"""Integration tests for analyst notes update."""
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
    raw = (SAMPLES / "auth_failures.eml").read_bytes()
    r = await client.post("/cases/upload-email",
        files={"email_file": ("auth.eml", raw, "message/rfc822")},
        follow_redirects=True)
    url = str(r.url)
    return url.rstrip("/").split("/")[-1]


class TestNotesUpdate:
    async def test_save_notes_redirects(self, client, case_id):
        r = await client.post(f"/cases/{case_id}/notes",
            data={"notes": "Confirmed phishing. Blocked sender domain."},
            follow_redirects=False)
        assert r.status_code == 303

    async def test_notes_appear_in_detail(self, client, case_id):
        await client.post(f"/cases/{case_id}/notes",
            data={"notes": "Escalated to Tier 2 analyst for IR."},
            follow_redirects=False)
        r = await client.get(f"/cases/{case_id}")
        assert r.status_code == 200
        assert b"Escalated to Tier 2" in r.content

    async def test_notes_appear_in_markdown_export(self, client, case_id):
        await client.post(f"/cases/{case_id}/notes",
            data={"notes": "IOCs submitted to threat intel platform."},
            follow_redirects=False)
        r = await client.get(f"/cases/{case_id}/export/markdown")
        assert r.status_code == 200
        assert b"IOCs submitted" in r.content

    async def test_notes_appear_in_html_export(self, client, case_id):
        await client.post(f"/cases/{case_id}/notes",
            data={"notes": "Phishing campaign confirmed. 3 users affected."},
            follow_redirects=False)
        r = await client.get(f"/cases/{case_id}/export/html")
        assert r.status_code == 200
        assert b"3 users affected" in r.content

    async def test_update_overwrites_notes(self, client, case_id):
        await client.post(f"/cases/{case_id}/notes",
            data={"notes": "First note"}, follow_redirects=False)
        await client.post(f"/cases/{case_id}/notes",
            data={"notes": "Updated note with more detail"}, follow_redirects=False)
        r = await client.get(f"/cases/{case_id}")
        assert b"Updated note" in r.content

    async def test_notes_missing_case_404(self, client):
        r = await client.post("/cases/GHOST/notes",
            data={"notes": "test"}, follow_redirects=False)
        assert r.status_code == 404
