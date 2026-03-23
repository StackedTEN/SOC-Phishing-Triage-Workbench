"""Unit tests for the phishing detection rule engine."""
from __future__ import annotations
import pytest
from app.schemas.case import AttachmentMeta, AuthResults, ExtractedURL, ParsedEmail
from app.services.phishing_detector import (
    rule_reply_to_mismatch, rule_return_path_mismatch, rule_display_name_spoof,
    rule_spf, rule_dkim, rule_dmarc, rule_suspicious_tld, rule_punycode,
    rule_raw_ip_url, rule_anchor_mismatch, rule_url_shortener, rule_excessive_links,
    rule_credential_language, rule_urgency_language, rule_executable_attachment,
    rule_macro_attachment, rule_suspicious_archive, rule_new_sender_domain,
    rule_malformed_auth_results, run_all_rules,
)

def make_parsed(**kw) -> ParsedEmail:
    defaults = dict(from_address="test@example.com", from_domain="example.com",
                    from_display_name="Test Sender", reply_to="", reply_to_domain="",
                    return_path="", return_path_domain="",
                    auth_results=AuthResults(spf="pass", dkim="pass", dmarc="pass"),
                    dkim_signature_present=True, urls=[], attachments=[],
                    body_text="", body_html="", received_hops=[])
    defaults.update(kw)
    return ParsedEmail(**defaults)

class TestReplyToMismatch:
    def test_detected(self):
        p = make_parsed(from_domain="legit.com", reply_to="x@evil.com", reply_to_domain="evil.com")
        f = rule_reply_to_mismatch(p, set())
        assert any(x.finding_id=="REPLY_TO_MISMATCH" for x in f)
    def test_same_domain(self):
        p = make_parsed(from_domain="x.com", reply_to="a@x.com", reply_to_domain="x.com")
        assert rule_reply_to_mismatch(p, set()) == []
    def test_missing_reply_to(self):
        p = make_parsed(from_domain="x.com", reply_to="", reply_to_domain="")
        assert rule_reply_to_mismatch(p, set()) == []

class TestReturnPathMismatch:
    def test_detected(self):
        p = make_parsed(from_domain="legit.com", return_path_domain="attacker.net")
        assert any(x.finding_id=="RETURN_PATH_MISMATCH" for x in rule_return_path_mismatch(p, set()))
    def test_same(self):
        p = make_parsed(from_domain="x.com", return_path_domain="x.com")
        assert rule_return_path_mismatch(p, set()) == []

class TestDisplayNameSpoof:
    def test_brand_bad_domain(self):
        p = make_parsed(from_display_name="PayPal Security", from_domain="scammer.xyz")
        assert any(x.finding_id=="DISPLAY_NAME_SPOOF" for x in rule_display_name_spoof(p, set()))
    def test_brand_legit_domain(self):
        p = make_parsed(from_display_name="PayPal", from_domain="paypal.com")
        assert rule_display_name_spoof(p, set()) == []
    def test_no_brand(self):
        p = make_parsed(from_display_name="Regular Person", from_domain="random.com")
        assert rule_display_name_spoof(p, set()) == []

class TestSPF:
    def test_fail(self):
        p = make_parsed(auth_results=AuthResults(spf="fail"))
        assert any(x.finding_id=="SPF_FAIL" for x in rule_spf(p, set()))
    def test_softfail(self):
        p = make_parsed(auth_results=AuthResults(spf="softfail"))
        assert any(x.finding_id=="SPF_SOFTFAIL" for x in rule_spf(p, set()))
    def test_missing(self):
        p = make_parsed(auth_results=AuthResults(spf=None))
        assert any(x.finding_id=="SPF_MISSING" for x in rule_spf(p, set()))
    def test_pass(self):
        p = make_parsed(auth_results=AuthResults(spf="pass"))
        assert rule_spf(p, set()) == []

class TestDKIM:
    def test_fail(self):
        p = make_parsed(auth_results=AuthResults(dkim="fail"), dkim_signature_present=True)
        assert any(x.finding_id=="DKIM_FAIL" for x in rule_dkim(p, set()))
    def test_missing(self):
        p = make_parsed(auth_results=AuthResults(dkim=None), dkim_signature_present=False)
        assert any(x.finding_id=="DKIM_MISSING" for x in rule_dkim(p, set()))

class TestDMARC:
    def test_fail_critical(self):
        p = make_parsed(auth_results=AuthResults(dmarc="fail"))
        f = rule_dmarc(p, set())
        assert any(x.finding_id=="DMARC_FAIL" for x in f)
        assert any(x.severity=="critical" for x in f)
    def test_missing(self):
        p = make_parsed(auth_results=AuthResults(dmarc=None))
        assert any(x.finding_id=="DMARC_MISSING" for x in rule_dmarc(p, set()))

class TestSuspiciousTLD:
    def test_xyz(self):
        p = make_parsed(from_domain="evil.xyz")
        assert any(x.finding_id=="SUSPICIOUS_TLD" for x in rule_suspicious_tld(p, set()))
    def test_com(self):
        assert rule_suspicious_tld(make_parsed(from_domain="example.com"), set()) == []

class TestPunycode:
    def test_domain(self):
        p = make_parsed(from_domain="xn--pple-43d.com")
        assert any(x.finding_id=="PUNYCODE_DOMAIN" for x in rule_punycode(p, set()))

class TestRawIPURL:
    def test_detected(self):
        u = ExtractedURL(url="http://192.168.1.1/login", is_raw_ip=True, host="192.168.1.1")
        p = make_parsed(urls=[u])
        assert any(x.finding_id=="RAW_IP_URL" for x in rule_raw_ip_url(p, set()))
    def test_not_detected(self):
        u = ExtractedURL(url="https://example.com", is_raw_ip=False, host="example.com")
        p = make_parsed(urls=[u])
        assert rule_raw_ip_url(p, set()) == []

class TestAnchorMismatch:
    def test_detected(self):
        u = ExtractedURL(url="http://evil.com/steal", display_text="paypal.com",
                         has_anchor_mismatch=True, anchor_mismatch_detail="mismatch", host="evil.com")
        p = make_parsed(urls=[u])
        assert any(x.finding_id=="URL_ANCHOR_MISMATCH" for x in rule_anchor_mismatch(p, set()))

class TestURLShortener:
    def test_detected(self):
        u = ExtractedURL(url="https://bit.ly/3abc", is_shortened=True, host="bit.ly")
        p = make_parsed(urls=[u])
        assert any(x.finding_id=="URL_SHORTENER" for x in rule_url_shortener(p, set()))

class TestCredentialLanguage:
    def test_detected(self):
        p = make_parsed(body_text="Please verify your account credentials immediately.")
        assert any(x.finding_id=="CREDENTIAL_LANGUAGE" for x in rule_credential_language(p, set()))
    def test_benign(self):
        p = make_parsed(body_text="Here is your quarterly newsletter.")
        assert rule_credential_language(p, set()) == []

class TestUrgencyLanguage:
    def test_detected(self):
        p = make_parsed(body_text="URGENT - your account will be suspended!")
        assert any(x.finding_id=="URGENCY_LANGUAGE" for x in rule_urgency_language(p, set()))

class TestAttachments:
    def test_executable(self):
        a = AttachmentMeta(filename="trojan.exe", content_type="application/octet-stream",
                           size_bytes=1024, extension=".exe", is_executable=True)
        p = make_parsed(attachments=[a])
        f = rule_executable_attachment(p, set())
        assert any(x.finding_id=="EXECUTABLE_ATTACHMENT" for x in f)
        assert any(x.severity=="critical" for x in f)
    def test_macro(self):
        a = AttachmentMeta(filename="report.xlsm", content_type="application/vnd.ms-excel.sheet.macroenabled.12",
                           size_bytes=2048, extension=".xlsm", is_macro_enabled=True)
        p = make_parsed(attachments=[a])
        assert any(x.finding_id=="MACRO_ATTACHMENT" for x in rule_macro_attachment(p, set()))
    def test_suspicious_archive(self):
        a = AttachmentMeta(filename="invoice_2024.zip", content_type="application/zip",
                           size_bytes=512, extension=".zip", is_archive=True)
        p = make_parsed(attachments=[a])
        assert any(x.finding_id=="SUSPICIOUS_ARCHIVE" for x in rule_suspicious_archive(p, set()))

class TestNewSenderDomain:
    def test_new(self):
        p = make_parsed(from_domain="new-phisher.com")
        f = rule_new_sender_domain(p, {"trusted.com"})
        assert any(x.finding_id=="NEW_SENDER_DOMAIN" for x in f)
    def test_known(self):
        p = make_parsed(from_domain="trusted.com")
        assert rule_new_sender_domain(p, {"trusted.com"}) == []

class TestEndToEnd:
    def test_phishing_sample_scores_high(self):
        from pathlib import Path
        from app.services.email_parser import parse_email_bytes
        from app.services.scoring import calculate_score
        raw = (Path("sample_data/credential_phish.eml")).read_bytes()
        p = parse_email_bytes(raw)
        f = run_all_rules(p, set())
        r = calculate_score(f)
        assert r.total_score >= 50
        assert r.verdict == "likely_phishing"
    def test_benign_scores_low(self):
        from pathlib import Path
        from app.services.email_parser import parse_email_bytes
        from app.services.scoring import calculate_score
        raw = (Path("sample_data/benign_business_email.eml")).read_bytes()
        p = parse_email_bytes(raw)
        f = run_all_rules(p, {"acmecorp.com"})
        r = calculate_score(f)
        assert r.total_score < 20
        assert r.verdict == "low_concern"
