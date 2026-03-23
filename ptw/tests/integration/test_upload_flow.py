"""Integration tests for .eml upload flow."""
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


class TestUploadFlow:
    async def test_upload_redirects_to_case(self, client):
        raw = (SAMPLES / "benign_business_email.eml").read_bytes()
        r = await client.post("/cases/upload-email",
            files={"email_file": ("benign.eml", raw, "message/rfc822")},
            follow_redirects=True)
        assert r.status_code == 200
        assert b"PTW-" in r.content

    async def test_phishing_scores_high(self, client):
        raw = (SAMPLES / "credential_phish.eml").read_bytes()
        r = await client.post("/cases/upload-email",
            files={"email_file": ("phish.eml", raw, "message/rfc822")},
            follow_redirects=True)
        assert r.status_code == 200
        assert b"Likely Phishing" in r.content or b"likely_phishing" in r.content

    async def test_empty_file_rejected(self, client):
        r = await client.post("/cases/upload-email",
            files={"email_file": ("empty.eml", b"   ", "message/rfc822")},
            follow_redirects=False)
        assert r.status_code in (400, 422)

    async def test_oversized_file_rejected(self, client):
        huge = b"X" * (6 * 1024 * 1024)
        r = await client.post("/cases/upload-email",
            files={"email_file": ("big.eml", huge, "message/rfc822")},
            follow_redirects=False)
        assert r.status_code in (400, 413)

    async def test_attachment_sample(self, client):
        raw = (SAMPLES / "suspicious_attachment.eml").read_bytes()
        r = await client.post("/cases/upload-email",
            files={"email_file": ("att.eml", raw, "message/rfc822")},
            follow_redirects=True)
        assert r.status_code == 200
        assert b"Attachments" in r.content

    async def test_case_detail_has_findings(self, client):
        raw = (SAMPLES / "credential_phish.eml").read_bytes()
        r = await client.post("/cases/upload-email",
            files={"email_file": ("phish.eml", raw, "message/rfc822")},
            follow_redirects=True)
        assert r.status_code == 200
        assert b"Findings" in r.content
        assert b"SPF" in r.content


class TestDetachedAttachments:
    async def test_upload_with_detached_exe_attachment(self, client):
        """Detached executable attachment should be hashed, flagged, and trigger EXECUTABLE_ATTACHMENT."""
        eml = (SAMPLES / "benign_business_email.eml").read_bytes()
        # Simulate a detached .exe file (just bytes — never executed)
        exe_content = b"MZ\x90\x00" + b"\x00" * 100  # PE header magic bytes
        r = await client.post(
            "/cases/upload-email",
            files={
                "email_file": ("benign.eml", eml, "message/rfc822"),
                "attachments": ("payload.exe", exe_content, "application/octet-stream"),
            },
            follow_redirects=True,
        )
        assert r.status_code == 200
        assert b"PTW-" in r.content
        # The case detail should show the executable attachment
        assert b"EXECUTABLE" in r.content or b"payload.exe" in r.content

    async def test_upload_with_detached_xlsm_attachment(self, client):
        """Detached macro-enabled Office file should be flagged."""
        eml = (SAMPLES / "benign_business_email.eml").read_bytes()
        xlsm_content = b"PK\x03\x04" + b"\x00" * 50  # ZIP magic (Office files are ZIP)
        r = await client.post(
            "/cases/upload-email",
            files={
                "email_file": ("benign.eml", eml, "message/rfc822"),
                "attachments": ("invoice.xlsm", xlsm_content, "application/vnd.ms-excel.sheet.macroenabled.12"),
            },
            follow_redirects=True,
        )
        assert r.status_code == 200
        assert b"PTW-" in r.content

    async def test_upload_with_multiple_attachments(self, client):
        """Multiple detached attachments should all be processed."""
        eml = (SAMPLES / "benign_business_email.eml").read_bytes()
        r = await client.post(
            "/cases/upload-email",
            files=[
                ("email_file", ("benign.eml", eml, "message/rfc822")),
                ("attachments", ("file1.pdf", b"%PDF-1.4", "application/pdf")),
                ("attachments", ("file2.zip", b"PK\x03\x04", "application/zip")),
            ],
            follow_redirects=True,
        )
        assert r.status_code == 200
        assert b"PTW-" in r.content

    async def test_raw_submit_with_detached_attachment(self, client):
        """Raw paste submission also accepts detached attachments."""
        eml_text = (SAMPLES / "reply_to_mismatch.eml").read_text(errors="replace")
        exe_content = b"MZ" + b"\x00" * 50
        r = await client.post(
            "/cases/submit-raw",
            files=[
                ("attachments", ("malware.exe", exe_content, "application/octet-stream")),
            ],
            data={"raw_full": eml_text, "raw_headers": "", "raw_body": ""},
            follow_redirects=True,
        )
        assert r.status_code == 200
        assert b"PTW-" in r.content

    async def test_oversized_attachment_rejected(self, client):
        """Attachment exceeding 10 MB limit should be rejected."""
        eml = (SAMPLES / "benign_business_email.eml").read_bytes()
        huge = b"\x00" * (11 * 1024 * 1024)
        r = await client.post(
            "/cases/upload-email",
            files={
                "email_file": ("benign.eml", eml, "message/rfc822"),
                "attachments": ("huge.bin", huge, "application/octet-stream"),
            },
            follow_redirects=False,
        )
        assert r.status_code == 413

    async def test_too_many_attachments_rejected(self, client):
        """More than 5 detached attachments should be rejected."""
        eml = (SAMPLES / "benign_business_email.eml").read_bytes()
        files = [("email_file", ("benign.eml", eml, "message/rfc822"))]
        for i in range(6):
            files.append(("attachments", (f"file{i}.txt", b"data", "text/plain")))
        r = await client.post(
            "/cases/upload-email",
            files=files,
            follow_redirects=False,
        )
        assert r.status_code == 400
