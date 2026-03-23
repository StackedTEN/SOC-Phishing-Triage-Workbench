"""Deterministic phishing detection rule engine.

Each rule takes a ParsedEmail and returns zero or more Finding objects.
Rules are independent, testable, and fully explainable.
"""
from __future__ import annotations
import re
from collections.abc import Callable
from typing import Final
from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.case import Finding, ParsedEmail
from app.utils.url_utils import SUSPICIOUS_TLDS, parse_url

logger = get_logger(__name__)

RuleFunc = Callable[[ParsedEmail, set[str]], list[Finding]]

BRAND_KEYWORDS: Final[frozenset[str]] = frozenset({
    "paypal","amazon","apple","google","microsoft","outlook","office365","office 365",
    "netflix","linkedin","facebook","instagram","twitter","x.com","chase","bank of america",
    "wellsfargo","citibank","usps","fedex","ups","dhl","irs","ssa","docusign",
    "dropbox","box","onedrive","icloud","zoom","teams","salesforce","adobe","support",
})
BRAND_LEGIT_DOMAINS: Final[frozenset[str]] = frozenset({
    "paypal.com","amazon.com","apple.com","google.com","microsoft.com","outlook.com",
    "live.com","hotmail.com","netflix.com","linkedin.com","facebook.com","instagram.com",
    "twitter.com","x.com","chase.com","bankofamerica.com","wellsfargo.com","citibank.com",
    "usps.com","fedex.com","ups.com","dhl.com","irs.gov","ssa.gov","docusign.com",
    "dropbox.com","box.com","icloud.com","zoom.us","salesforce.com","adobe.com",
})

_CRED_PATTERNS: Final[list[re.Pattern]] = [
    re.compile(r"\bverify\s+your\s+(account|identity|email|password)\b", re.I),
    re.compile(r"\benter\s+your\s+(password|credentials|login|username)\b", re.I),
    re.compile(r"\bconfirm\s+your\s+(account|email|identity|details)\b", re.I),
    re.compile(r"\b(login|sign[\s\-]?in)\s+to\s+(your\s+)?(account|wallet)\b", re.I),
    re.compile(r"\breset\s+your\s+password\b", re.I),
    re.compile(r"\baccount\s+(has\s+been\s+)?(suspended|compromised|locked|disabled)\b", re.I),
    re.compile(r"\bclick\s+here\s+to\s+(verify|update|confirm|secure)\b", re.I),
    re.compile(r"\bupdate\s+(your\s+)?(billing|payment|account)\s+info\b", re.I),
    re.compile(r"\bcredentials?\b.*\bexpir\b", re.I),
]

_URGENCY_PATTERNS: Final[list[re.Pattern]] = [
    re.compile(r"\b(urgent|urgently|immediately|right away|asap)\b", re.I),
    re.compile(r"\b(final\s+notice|last\s+warning|action\s+required|immediate\s+action)\b", re.I),
    re.compile(r"\baccount\s+will\s+be\s+(deleted|terminated|suspended|closed)\b", re.I),
    re.compile(r"\b(limited\s+time|expires?\s+(today|tonight|in\s+\d+\s+hours?))\b", re.I),
    re.compile(r"\bpayment\s+(failed|declined|overdue|required|due)\b", re.I),
    re.compile(r"\binvoice\s+(attached|enclosed|due|overdue)\b", re.I),
    re.compile(r"\byou\s+have\s+(won|been\s+selected|been\s+chosen)\b", re.I),
    re.compile(r"\b(prize|reward|gift\s+card|sweepstakes|lottery)\b", re.I),
]


def _f(finding_id: str, title: str, severity: str, score_delta: int,
       evidence: str, explanation: str) -> Finding:
    return Finding(finding_id=finding_id, title=title,
                   severity=severity, score_delta=score_delta,  # type: ignore[arg-type]
                   evidence=evidence, explanation=explanation)


def rule_reply_to_mismatch(p: ParsedEmail, _: set[str]) -> list[Finding]:
    if not p.reply_to_domain or not p.from_domain:
        return []
    if p.from_domain != p.reply_to_domain:
        return [_f("REPLY_TO_MISMATCH", "Reply-To Domain Differs from Sender", "high", 25,
                   f"From: {p.from_domain} | Reply-To: {p.reply_to_domain}",
                   "Legitimate mail uses the same domain for From and Reply-To. "
                   "A mismatch redirects replies to attacker-controlled addresses.")]
    return []


def rule_return_path_mismatch(p: ParsedEmail, _: set[str]) -> list[Finding]:
    if not p.return_path_domain or not p.from_domain:
        return []
    if p.from_domain != p.return_path_domain:
        return [_f("RETURN_PATH_MISMATCH", "Return-Path Domain Mismatch", "medium", 15,
                   f"From: {p.from_domain} | Return-Path: {p.return_path_domain}",
                   "The envelope sender (Return-Path) should match the From domain "
                   "in legitimate mail. Mismatches indicate spoofing or forwarding abuse.")]
    return []


def rule_display_name_spoof(p: ParsedEmail, _: set[str]) -> list[Finding]:
    name_lower = p.from_display_name.lower()
    if not name_lower or not p.from_domain:
        return []
    matched_brand = next((b for b in BRAND_KEYWORDS if b in name_lower), None)
    if matched_brand and p.from_domain not in BRAND_LEGIT_DOMAINS:
        return [_f("DISPLAY_NAME_SPOOF", "Display Name Impersonates Known Brand", "high", 20,
                   f"Display '{matched_brand}' but sending domain '{p.from_domain}'",
                   "Attackers use trusted brand names as display names while sending "
                   "from unrelated domains, exploiting users who only check the name.")]
    return []


def rule_spf(p: ParsedEmail, _: set[str]) -> list[Finding]:
    spf = p.auth_results.spf
    if spf is None:
        return [_f("SPF_MISSING", "SPF Result Absent", "low", 5,
                   "No SPF result in Authentication-Results or Received-SPF",
                   "Without SPF checking the sending server cannot be verified as authorized.")]
    if spf == "fail":
        return [_f("SPF_FAIL", "SPF Check Failed", "high", 20, f"SPF result: {spf}",
                   "Hard fail means the sending server is explicitly NOT authorized. "
                   "Strong phishing indicator.")]
    if spf in ("softfail", "neutral"):
        return [_f("SPF_SOFTFAIL", "SPF Soft Fail or Neutral", "medium", 10,
                   f"SPF result: {spf}",
                   "The sending server is not in the authorized list but the domain "
                   "has not configured a hard fail policy.")]
    return []


def rule_dkim(p: ParsedEmail, _: set[str]) -> list[Finding]:
    dkim = p.auth_results.dkim
    if dkim is None and not p.dkim_signature_present:
        return [_f("DKIM_MISSING", "DKIM Signature Absent", "low", 5,
                   "No DKIM-Signature header and no DKIM result",
                   "Legitimate domains almost always DKIM-sign outbound mail.")]
    if dkim == "fail":
        return [_f("DKIM_FAIL", "DKIM Verification Failed", "high", 20,
                   f"DKIM result: {dkim}",
                   "Message content or headers were altered in transit or the "
                   "signature was forged.")]
    return []


def rule_dmarc(p: ParsedEmail, _: set[str]) -> list[Finding]:
    dmarc = p.auth_results.dmarc
    if dmarc is None:
        return [_f("DMARC_MISSING", "DMARC Result Absent", "low", 5,
                   "No DMARC result found",
                   "Without DMARC no alignment check was performed.")]
    if dmarc == "fail":
        return [_f("DMARC_FAIL", "DMARC Alignment Failed", "critical", 25,
                   f"DMARC result: {dmarc}",
                   "DMARC failure means both SPF and DKIM alignment failed. "
                   "Strongly indicates spoofing.")]
    return []


def rule_suspicious_tld(p: ParsedEmail, _: set[str]) -> list[Finding]:
    if not p.from_domain:
        return []
    parts = p.from_domain.lower().rsplit(".", 1)
    tld = f".{parts[-1]}" if len(parts) > 1 else ""
    if tld in SUSPICIOUS_TLDS:
        return [_f("SUSPICIOUS_TLD", "Sender Uses High-Risk TLD", "medium", 15,
                   f"TLD: {tld} (domain: {p.from_domain})",
                   f"'{tld}' is frequently abused for phishing campaigns.")]
    return []


def rule_punycode(p: ParsedEmail, _: set[str]) -> list[Finding]:
    findings = []
    if "xn--" in p.from_domain.lower():
        findings.append(_f("PUNYCODE_DOMAIN", "Punycode / IDN Domain Detected", "high", 20,
                           f"From domain: {p.from_domain}",
                           "Punycode domains can look identical to legitimate ones "
                           "(homograph/IDN spoofing attack)."))
    for u in p.urls:
        if "xn--" in u.host.lower():
            findings.append(_f("PUNYCODE_URL", "Punycode / IDN in URL", "high", 15,
                               f"URL host: {u.host}",
                               "A punycode URL may visually appear legitimate."))
            break
    return findings


def rule_raw_ip_url(p: ParsedEmail, _: set[str]) -> list[Finding]:
    raw_ip = [u for u in p.urls if u.is_raw_ip]
    if raw_ip:
        examples = ", ".join(u.url[:60] for u in raw_ip[:3])
        return [_f("RAW_IP_URL", "URLs Contain Raw IP Addresses", "high", 20,
                   f"{len(raw_ip)} raw-IP URL(s): {examples}",
                   "Legitimate services use domain names. Raw IPs are used to host "
                   "phishing pages and avoid domain-based blocklists.")]
    return []


def rule_anchor_mismatch(p: ParsedEmail, _: set[str]) -> list[Finding]:
    mm = [u for u in p.urls if u.has_anchor_mismatch]
    if mm:
        first = mm[0]
        return [_f("URL_ANCHOR_MISMATCH", "Link Text Mismatches Actual Destination", "high", 20,
                   first.anchor_mismatch_detail or f"'{first.display_text[:50]}' → {first.url[:80]}",
                   "Classic phishing deception: visible text shows a trusted domain "
                   "while href points elsewhere.")]
    return []


def rule_url_shortener(p: ParsedEmail, _: set[str]) -> list[Finding]:
    short = [u for u in p.urls if u.is_shortened]
    if short:
        examples = ", ".join(u.url[:60] for u in short[:3])
        return [_f("URL_SHORTENER", "URL Shortening Service Detected", "medium", 10,
                   f"{len(short)} shortened URL(s): {examples}",
                   "Shorteners obscure the true destination, preventing assessment.")]
    return []


def rule_excessive_links(p: ParsedEmail, _: set[str]) -> list[Finding]:
    threshold = get_settings().max_links_before_flag
    if len(p.urls) > threshold:
        return [_f("EXCESSIVE_LINKS", "Unusually High Number of Links", "low", 5,
                   f"URL count: {len(p.urls)} (threshold: {threshold})",
                   "High link density is characteristic of mass phishing campaigns.")]
    return []


def rule_credential_language(p: ParsedEmail, _: set[str]) -> list[Finding]:
    body = (p.body_text + " " + p.body_html)[:50000]
    if not body.strip():
        return []
    matched = [m.group(0)[:60] for pat in _CRED_PATTERNS if (m := pat.search(body))]
    if matched:
        return [_f("CREDENTIAL_LANGUAGE", "Credential Harvesting Language Detected", "high", 20,
                   "Matched: " + " | ".join(matched[:3]),
                   "Language commonly used to pressure recipients into entering credentials.")]
    return []


def rule_urgency_language(p: ParsedEmail, _: set[str]) -> list[Finding]:
    body = (p.body_text + " " + p.body_html + " " + (p.subject or ""))[:50000]
    if not body.strip():
        return []
    matched = [m.group(0)[:60] for pat in _URGENCY_PATTERNS if (m := pat.search(body))]
    if matched:
        return [_f("URGENCY_LANGUAGE", "Urgency or Pressure Language Detected", "medium", 10,
                   "Matched: " + " | ".join(matched[:3]),
                   "Artificial urgency pressures recipients into acting without thinking.")]
    return []


def rule_executable_attachment(p: ParsedEmail, _: set[str]) -> list[Finding]:
    execs = [a for a in p.attachments if a.is_executable]
    if execs:
        return [_f("EXECUTABLE_ATTACHMENT", "Executable File Attachment Detected", "critical", 30,
                   f"Executable: {', '.join(a.filename for a in execs[:3])}",
                   "Executables (.exe, .bat, .ps1, etc.) in email are almost always malicious.")]
    return []


def rule_macro_attachment(p: ParsedEmail, _: set[str]) -> list[Finding]:
    macros = [a for a in p.attachments if a.is_macro_enabled]
    if macros:
        return [_f("MACRO_ATTACHMENT", "Macro-Enabled Office Document Detected", "high", 20,
                   f"Macro: {', '.join(a.filename for a in macros[:3])}",
                   "Macro-enabled documents (.xlsm, .docm, etc.) execute arbitrary code "
                   "when opened — primary ransomware delivery mechanism.")]
    return []


def rule_suspicious_archive(p: ParsedEmail, _: set[str]) -> list[Finding]:
    patterns = [re.compile(r"(invoice|payment|order|receipt|document|urgent|confidential)", re.I),
                re.compile(r"\d{4,}", re.I)]
    for a in p.attachments:
        if a.is_archive and any(pat.search(a.filename) for pat in patterns):
            return [_f("SUSPICIOUS_ARCHIVE", "Suspicious Archive Attachment Name", "medium", 15,
                       f"Archive: {a.filename}",
                       "Invoice/payment-named archives are commonly used to deliver malware "
                       "while bypassing attachment filters.")]
    return []


def rule_new_sender_domain(p: ParsedEmail, known: set[str]) -> list[Finding]:
    if not p.from_domain:
        return []
    if p.from_domain not in known:
        return [_f("NEW_SENDER_DOMAIN", "Sender Domain Not Previously Seen", "low", 8,
                   f"First-seen domain: {p.from_domain}",
                   "Phishing campaigns often use freshly registered domains to evade "
                   "reputation-based blocklists.")]
    return []


def rule_malformed_auth_results(p: ParsedEmail, _: set[str]) -> list[Finding]:
    raw = p.auth_results.raw
    if not raw:
        return []
    suspicious = [re.compile(r"localhost", re.I), re.compile(r"127\.0\.0\.1")]
    if any(pat.search(raw) for pat in suspicious):
        return [_f("MALFORMED_AUTH_RESULTS", "Suspicious Auth-Results Header", "medium", 15,
                   f"Auth-Results: {raw[:200]}",
                   "Auth headers referencing localhost may be forged by an attacker-controlled "
                   "relay to make spoofed mail appear authenticated.")]
    return []


def rule_many_received_hops(p: ParsedEmail, _: set[str]) -> list[Finding]:
    threshold = get_settings().max_received_hops_before_flag
    if len(p.received_hops) > threshold:
        return [_f("MANY_RECEIVED_HOPS", "Unusual Number of Mail Relay Hops", "low", 5,
                   f"Hop count: {len(p.received_hops)} (threshold: {threshold})",
                   "Legitimate mail traverses 2–5 servers. High hop counts may indicate "
                   "deliberate origin obfuscation.")]
    return []


ALL_RULES: list[RuleFunc] = [
    rule_reply_to_mismatch, rule_return_path_mismatch, rule_display_name_spoof,
    rule_spf, rule_dkim, rule_dmarc, rule_suspicious_tld, rule_punycode,
    rule_raw_ip_url, rule_anchor_mismatch, rule_url_shortener, rule_excessive_links,
    rule_credential_language, rule_urgency_language, rule_executable_attachment,
    rule_macro_attachment, rule_suspicious_archive, rule_new_sender_domain,
    rule_malformed_auth_results, rule_many_received_hops,
]


def run_all_rules(parsed: ParsedEmail, known_domains: set[str]) -> list[Finding]:
    """Execute all registered rules and return combined findings."""
    all_findings: list[Finding] = []
    for rule in ALL_RULES:
        try:
            all_findings.extend(rule(parsed, known_domains))
        except Exception as e:
            logger.error("rule_execution_error", rule=rule.__name__, error=str(e))
    return all_findings
