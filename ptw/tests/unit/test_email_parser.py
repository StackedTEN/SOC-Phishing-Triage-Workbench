"""Unit tests for email parser."""
from __future__ import annotations
from pathlib import Path
import pytest
from app.services.email_parser import parse_email_bytes, parse_email_string, _parse_auth_results
from app.utils.url_utils import extract_domain, extract_urls_from_text, parse_url

SAMPLES = Path(__file__).parent.parent.parent / "sample_data"


class TestDomainExtraction:
    def test_simple_email(self):
        assert extract_domain("user@example.com") == "example.com"
    def test_display_name(self):
        assert extract_domain("John <user@corp.org>") == "corp.org"
    def test_already_domain(self):
        assert extract_domain("example.com") == "example.com"
    def test_empty(self):
        assert extract_domain("") == ""
    def test_angle_brackets(self):
        assert extract_domain("<bounce@mail.io>") == "mail.io"


class TestURLExtraction:
    def test_basic(self):
        assert "https://example.com/path" in extract_urls_from_text("Click https://example.com/path")
    def test_multiple(self):
        assert len(extract_urls_from_text("http://a.com and https://b.org")) == 2
    def test_none(self):
        assert extract_urls_from_text("no links") == []
    def test_dedup(self):
        urls = extract_urls_from_text("http://x.com http://x.com")
        assert urls.count("http://x.com") == 1


class TestURLParsing:
    def test_raw_ip(self):
        assert parse_url("http://192.168.1.100/phish").is_raw_ip is True
    def test_domain_not_raw_ip(self):
        assert parse_url("https://paypal.com/login").is_raw_ip is False
    def test_shortener(self):
        assert parse_url("https://bit.ly/3xyz").is_shortened is True
    def test_not_shortener(self):
        assert parse_url("https://legitimate.com/page").is_shortened is False
    def test_suspicious_tld(self):
        assert parse_url("http://evil.xyz/payload").is_suspicious_tld is True
    def test_normal_tld(self):
        assert parse_url("https://example.com").is_suspicious_tld is False
    def test_punycode(self):
        assert parse_url("http://xn--pple-43d.com/login").is_punycode is True
    def test_no_punycode(self):
        assert parse_url("https://apple.com").is_punycode is False


class TestAuthParsing:
    def test_all_pass(self):
        h = "mx.x.com; spf=pass; dkim=pass; dmarc=pass"
        a = _parse_auth_results(h)
        assert a.spf == "pass" and a.dkim == "pass" and a.dmarc == "pass"
    def test_all_fail(self):
        h = "mx.x.com; spf=fail; dkim=fail; dmarc=fail"
        a = _parse_auth_results(h)
        assert a.spf == "fail" and a.dkim == "fail" and a.dmarc == "fail"
    def test_softfail(self):
        a = _parse_auth_results("mx; spf=softfail")
        assert a.spf == "softfail"
    def test_empty(self):
        a = _parse_auth_results("")
        assert a.spf is None and a.dkim is None and a.dmarc is None


class TestEmailParsing:
    def test_benign(self):
        raw = (SAMPLES / "benign_business_email.eml").read_bytes()
        p = parse_email_bytes(raw)
        assert "acmecorp.com" in p.from_domain
        assert p.auth_results.spf == "pass"
        assert p.auth_results.dmarc == "pass"

    def test_credential_phish(self):
        raw = (SAMPLES / "credential_phish.eml").read_bytes()
        p = parse_email_bytes(raw)
        assert p.from_domain == "paypa1-secure.top"
        assert p.auth_results.spf == "fail"
        assert p.auth_results.dmarc == "fail"
        assert len(p.urls) > 0

    def test_reply_to_mismatch(self):
        raw = (SAMPLES / "reply_to_mismatch.eml").read_bytes()
        p = parse_email_bytes(raw)
        assert p.from_domain == "legitcorp.com"
        assert p.reply_to_domain != p.from_domain

    def test_suspicious_attachment(self):
        raw = (SAMPLES / "suspicious_attachment.eml").read_bytes()
        p = parse_email_bytes(raw)
        assert any(a.is_macro_enabled for a in p.attachments)
        assert any(a.is_archive for a in p.attachments)

    def test_empty(self):
        p = parse_email_bytes(b"")
        assert p.from_address == ""

    def test_from_string(self):
        raw = (SAMPLES / "benign_business_email.eml").read_bytes().decode("utf-8", errors="replace")
        p = parse_email_string(raw)
        assert "acmecorp.com" in p.from_domain

    def test_executable_attachment(self):
        raw = b"""From: x@y.com\nTo: a@b.com\nSubject: T\nMIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b"

--b
Content-Type: text/plain

Body.

--b
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="evil.exe"
Content-Transfer-Encoding: base64

dGVzdA==

--b--
"""
        p = parse_email_bytes(raw)
        assert any(a.is_executable for a in p.attachments)
