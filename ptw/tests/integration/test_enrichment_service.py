"""Integration tests for enrichment routes and SSRF protections."""
from __future__ import annotations
from pathlib import Path
import pytest, pytest_asyncio
from httpx import ASGITransport, AsyncClient
from app.core.security import is_ssrf_safe_ip, validate_url_scheme
from app.services.enrichment_service import _check_api_url_safe, _resolve_and_check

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
    raw = (SAMPLES / "credential_phish.eml").read_bytes()
    r = await client.post("/cases/upload-email",
        files={"email_file": ("phish.eml", raw, "message/rfc822")},
        follow_redirects=True)
    return str(r.url).rstrip("/").split("/")[-1]


class TestSSRFProtections:
    def test_rfc1918_10_blocked(self):
        assert is_ssrf_safe_ip("10.0.0.1") is False
    def test_rfc1918_192_blocked(self):
        assert is_ssrf_safe_ip("192.168.1.1") is False
    def test_rfc1918_172_blocked(self):
        assert is_ssrf_safe_ip("172.16.0.1") is False
    def test_loopback_blocked(self):
        assert is_ssrf_safe_ip("127.0.0.1") is False
    def test_metadata_blocked(self):
        assert is_ssrf_safe_ip("169.254.169.254") is False
    def test_public_allowed(self):
        assert is_ssrf_safe_ip("8.8.8.8") is True
    def test_invalid_blocked(self):
        assert is_ssrf_safe_ip("not-an-ip") is False

    def test_localhost_resolve_blocked(self):
        with pytest.raises(ValueError):
            _resolve_and_check("localhost")

    def test_javascript_scheme_blocked(self):
        with pytest.raises(ValueError):
            _check_api_url_safe("javascript:alert(1)")
    def test_file_scheme_blocked(self):
        with pytest.raises(ValueError):
            _check_api_url_safe("file:///etc/passwd")
    def test_localhost_url_blocked(self):
        with pytest.raises(ValueError):
            _check_api_url_safe("http://localhost/internal")
    def test_rfc1918_url_blocked(self):
        with pytest.raises(ValueError):
            _check_api_url_safe("http://192.168.0.1/api")


class TestEnrichmentUI:
    async def test_panel_renders(self, client, case_id):
        r = await client.get(f"/cases/{case_id}/enrich")
        assert r.status_code == 200
        assert b"Threat Intelligence" in r.content
        assert b"External Disclosure Warning" in r.content

    async def test_panel_shows_services(self, client, case_id):
        r = await client.get(f"/cases/{case_id}/enrich")
        assert b"VirusTotal" in r.content
        assert b"URLScan" in r.content

    async def test_missing_case_404(self, client):
        r = await client.get("/cases/GHOST/enrich")
        assert r.status_code == 404

    async def test_submit_without_confirmation_rejected(self, client, case_id):
        r = await client.post(f"/cases/{case_id}/enrich",
            data={"service": "virustotal",
                  "indicator": ["url|https://evil.com"]})
        assert r.status_code == 400
        assert b"confirmation" in r.content.lower() or b"cancelled" in r.content

    async def test_submit_no_indicators_rejected(self, client, case_id):
        r = await client.post(f"/cases/{case_id}/enrich",
            data={"service": "virustotal", "analyst_confirmed": "yes"})
        assert r.status_code == 400

    async def test_submit_disabled_fails_gracefully(self, client, case_id):
        r = await client.post(f"/cases/{case_id}/enrich",
            data={"service": "virustotal", "analyst_confirmed": "yes",
                  "indicator": ["url|https://evil.com"]})
        # Services disabled → graceful error shown, no traceback
        assert r.status_code in (200, 400)
        assert b"Traceback" not in r.content

    async def test_case_detail_has_enrich_button(self, client, case_id):
        r = await client.get(f"/cases/{case_id}")
        assert b"Threat Intel" in r.content or b"enrich" in r.content
