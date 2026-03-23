"""RFC 822 / MIME email parser.

Parses raw email bytes or strings into a structured ParsedEmail object.
All parsing is done using stdlib email module only — no shell calls,
no external processes, no dynamic evaluation.
"""
from __future__ import annotations

import email
import email.header
import email.message
import email.policy
import email.utils
import pathlib
import re
from typing import Any

from app.core.logging import get_logger
from app.core.security import hash_bytes, sanitize_filename
from app.schemas.case import AttachmentMeta, AuthResults, ExtractedURL, ParsedEmail
from app.utils.html_sanitizer import sanitize_email_html
from app.utils.url_utils import (
    check_anchor_mismatch,
    extract_domain,
    extract_urls_from_html,
    extract_urls_from_text,
    parse_url,
)

logger = get_logger(__name__)

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB

EXECUTABLE_EXTS: frozenset[str] = frozenset({
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".wsh",
    ".msi", ".com", ".scr", ".pif", ".hta", ".cpl", ".dll", ".lnk", ".jar",
    ".reg", ".inf", ".chm",
})
MACRO_EXTS: frozenset[str] = frozenset({
    ".xlsm", ".xlsb", ".docm", ".pptm", ".dotm", ".xltm",
    ".xlam", ".potm", ".ppam", ".sldm",
})
ARCHIVE_EXTS: frozenset[str] = frozenset({
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".cab", ".iso", ".ace",
})


def _decode_header(raw: str | None) -> str:
    """Decode RFC 2047-encoded header value to a plain Unicode string."""
    if not raw:
        return ""
    try:
        parts = email.header.decode_header(raw)
        decoded = []
        for part_bytes, charset in parts:
            if isinstance(part_bytes, bytes):
                cs = charset or "utf-8"
                try:
                    decoded.append(part_bytes.decode(cs, errors="replace"))
                except (LookupError, ValueError):
                    decoded.append(part_bytes.decode("utf-8", errors="replace"))
            else:
                decoded.append(str(part_bytes))
        return "".join(decoded).strip()
    except Exception:
        return str(raw).strip()


def _extract_address_parts(header_val: str) -> tuple[str, str, str]:
    """Return (display_name, email_address, domain) from an address header."""
    if not header_val:
        return "", "", ""
    try:
        display_name, addr = email.utils.parseaddr(header_val)
        display_name = _decode_header(display_name) if display_name else ""
        addr = addr.strip().lower()
        domain = extract_domain(addr)
        return display_name, addr, domain
    except Exception:
        return "", header_val.strip(), extract_domain(header_val)


def _parse_auth_results(header_val: str) -> AuthResults:
    """Parse Authentication-Results header into structured SPF/DKIM/DMARC fields."""
    if not header_val:
        return AuthResults(raw="")
    raw = header_val[:2000]

    def _find(text: str, proto: str) -> str | None:
        m = re.search(rf"\b{re.escape(proto)}\s*=\s*(\w+)", text, re.I)
        return m.group(1).lower() if m else None

    spf = _find(raw, "spf")
    dkim = _find(raw, "dkim")
    dmarc = _find(raw, "dmarc")

    # Fallback: parse Received-SPF style where first word is the result
    if not spf:
        parts = raw.strip().split()
        if parts and parts[0].lower() in (
            "pass", "fail", "softfail", "neutral", "none", "permerror", "temperror"
        ):
            spf = parts[0].lower()

    return AuthResults(spf=spf, dkim=dkim, dmarc=dmarc, raw=raw)


def _get_payload_text(part: email.message.Message) -> str:
    """Safely decode a message part payload to a UTF-8 string."""
    try:
        payload = part.get_payload(decode=True)
        if not payload:
            return ""
        if len(payload) > MAX_BODY_BYTES:
            payload = payload[:MAX_BODY_BYTES]
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except (LookupError, ValueError):
            return payload.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _extract_attachments(msg: email.message.Message) -> list[AttachmentMeta]:
    """Walk MIME parts and extract attachment metadata.

    Attachment content is hashed but never stored or executed.
    """
    attachments: list[AttachmentMeta] = []
    seen: set[str] = set()

    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
        safe_name = sanitize_filename(filename) or "unnamed_attachment"
        if safe_name in seen:
            continue
        seen.add(safe_name)

        content_type = part.get_content_type() or "application/octet-stream"
        payload = part.get_payload(decode=True) or b""
        ext = pathlib.Path(safe_name).suffix.lower()

        attachments.append(
            AttachmentMeta(
                filename=safe_name,
                content_type=content_type,
                size_bytes=len(payload),
                hashes=hash_bytes(payload) if payload else {},
                extension=ext,
                is_executable=ext in EXECUTABLE_EXTS,
                is_macro_enabled=ext in MACRO_EXTS,
                is_archive=ext in ARCHIVE_EXTS,
                is_suspicious_extension=ext in EXECUTABLE_EXTS or ext in MACRO_EXTS,
            )
        )
    return attachments


def _build_urls(
    text_urls: list[str],
    html_pairs: list[tuple[str, str]],
) -> list[ExtractedURL]:
    """Combine text and HTML URL sources into deduplicated ExtractedURL list."""
    seen: set[str] = set()
    result: list[ExtractedURL] = []

    for url in text_urls:
        if url in seen:
            continue
        seen.add(url)
        p = parse_url(url)
        result.append(
            ExtractedURL(
                url=url,
                source="text",
                is_shortened=p.is_shortened,
                is_raw_ip=p.is_raw_ip,
                scheme=p.scheme,
                host=p.host,
            )
        )

    for href, display_text in html_pairs:
        mismatch, detail = check_anchor_mismatch(href, display_text)
        if href not in seen:
            seen.add(href)
            p = parse_url(href)
            result.append(
                ExtractedURL(
                    url=href,
                    display_text=display_text,
                    source="html",
                    is_shortened=p.is_shortened,
                    is_raw_ip=p.is_raw_ip,
                    scheme=p.scheme,
                    host=p.host,
                    has_anchor_mismatch=mismatch,
                    anchor_mismatch_detail=detail,
                )
            )
    return result


def _parse_message(msg: email.message.Message) -> ParsedEmail:
    """Internal: extract all fields from a parsed email.message.Message."""
    # Address headers
    raw_from = _decode_header(msg.get("From", ""))
    display_name, from_addr, from_domain = _extract_address_parts(raw_from)
    _, reply_to, reply_to_domain = _extract_address_parts(
        _decode_header(msg.get("Reply-To", ""))
    )
    return_path_raw = _decode_header(msg.get("Return-Path", "")).strip("<> ")
    return_path_domain = extract_domain(return_path_raw)

    # Authentication
    all_auth = msg.get_all("Authentication-Results") or []
    auth_raw = " ".join(_decode_header(a) for a in all_auth)
    auth = _parse_auth_results(auth_raw)
    if not auth.spf:
        spf_header = _decode_header(msg.get("Received-SPF", ""))
        if spf_header:
            spf_auth = _parse_auth_results(spf_header)
            auth = AuthResults(
                spf=spf_auth.spf, dkim=auth.dkim, dmarc=auth.dmarc, raw=auth_raw
            )

    received_hops = [
        _decode_header(r)[:500] for r in (msg.get_all("Received") or [])
    ]

    # Body extraction
    body_text = ""
    body_html = ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            if ct == "text/plain" and not body_text:
                body_text = _get_payload_text(part)
            elif ct == "text/html" and not body_html:
                body_html = _get_payload_text(part)
    else:
        ct = msg.get_content_type()
        if ct == "text/html":
            body_html = _get_payload_text(msg)
        else:
            body_text = _get_payload_text(msg)

    body_html_sanitized = sanitize_email_html(body_html) if body_html else ""

    # URL extraction
    text_urls = extract_urls_from_text(body_text)
    html_pairs: list[tuple[str, str]] = []
    if body_html:
        html_pairs = extract_urls_from_html(body_html)
        for u in extract_urls_from_text(body_html):
            if u not in text_urls:
                text_urls.append(u)

    return ParsedEmail(
        raw_from=raw_from,
        from_display_name=display_name,
        from_address=from_addr,
        from_domain=from_domain,
        reply_to=reply_to,
        reply_to_domain=reply_to_domain,
        return_path=return_path_raw,
        return_path_domain=return_path_domain,
        to=_decode_header(msg.get("To", "")),
        cc=_decode_header(msg.get("Cc", "")),
        subject=_decode_header(msg.get("Subject", "")),
        date=_decode_header(msg.get("Date", "")),
        message_id=_decode_header(msg.get("Message-ID", "")),
        auth_results=auth,
        dkim_signature_present=bool(msg.get("DKIM-Signature")),
        received_hops=received_hops,
        urls=_build_urls(text_urls, html_pairs),
        attachments=_extract_attachments(msg),
        body_text=body_text,
        body_html=body_html,
        body_html_sanitized=body_html_sanitized,
    )


def parse_email_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw .eml bytes into a ParsedEmail."""
    try:
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)
        return _parse_message(msg)
    except Exception as e:
        logger.error("email_parse_error", error=str(e))
        return ParsedEmail()


def parse_email_string(raw_str: str) -> ParsedEmail:
    """Parse a raw email string into a ParsedEmail."""
    try:
        msg = email.message_from_string(raw_str, policy=email.policy.compat32)
        return _parse_message(msg)
    except Exception as e:
        logger.error("email_string_parse_error", error=str(e))
        return ParsedEmail()


def parse_headers_and_body(raw_headers: str, raw_body: str) -> ParsedEmail:
    """Combine separately pasted headers and body text, then parse."""
    combined = raw_headers.strip() + "\n\n" + raw_body.strip()
    return parse_email_string(combined)
