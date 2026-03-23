"""HTML sanitizer — safe email HTML rendering for analyst review.

Never renders raw email HTML. All email HTML is sanitized before
storage or display, stripping scripts, event handlers, iframes,
and other active content while preserving basic formatting.
"""
from __future__ import annotations
import re
import bleach
from markupsafe import Markup

ALLOWED_TAGS: list[str] = [
    "p","br","div","span","b","strong","i","em","u",
    "h1","h2","h3","h4","h5","h6",
    "ul","ol","li","table","thead","tbody","tr","th","td",
    "blockquote","pre","code","hr","a",
]

ALLOWED_ATTRIBUTES: dict[str, list[str]] = {
    "a": ["href", "title"],
    "td": ["colspan", "rowspan"],
    "th": ["colspan", "rowspan"],
    "span": ["class"],
    "div": ["class"],
    "p": ["class"],
}


def sanitize_email_html(raw_html: str, max_length: int = 50_000) -> str:
    """Strip dangerous HTML and deactivate links for safe analyst preview."""
    if not raw_html:
        return ""
    truncated = raw_html[:max_length]
    try:
        cleaned = bleach.clean(
            truncated,
            tags=ALLOWED_TAGS,
            attributes=ALLOWED_ATTRIBUTES,
            protocols=["http", "https", "mailto"],
            strip=True,
            strip_comments=True,
        )
    except Exception:
        return "(HTML sanitization failed — content not shown)"
    # Deactivate links so they cannot be clicked in preview
    cleaned = re.sub(
        r'\bhref=(["\'])(.*?)\1',
        lambda m: f'data-original-href={m.group(1)}{m.group(2)}{m.group(1)} href="#"',
        cleaned,
        flags=re.IGNORECASE,
    )
    return cleaned


def sanitize_text_for_display(text: str, max_length: int = 10_000) -> str:
    """HTML-escape plain text for safe display in templates."""
    if not text:
        return ""
    return str(Markup.escape(text[:max_length]))


def truncate_for_preview(text: str, max_chars: int = 2000) -> str:
    if not text:
        return ""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n\n[... truncated at {max_chars} chars ...]"
