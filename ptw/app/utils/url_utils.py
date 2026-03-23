"""URL extraction, parsing, and analysis utilities."""
from __future__ import annotations
import re
import urllib.parse
from typing import NamedTuple

URL_SHORTENERS: frozenset[str] = frozenset({
    "bit.ly","tinyurl.com","t.co","ow.ly","is.gd","buff.ly","adf.ly","goo.gl",
    "short.link","rebrand.ly","cutt.ly","shorte.st","linktr.ee","tiny.cc","v.gd",
    "u.to","lnkd.in","db.tt","po.st","bc.vc","cli.gs","snipurl.com",
})

SUSPICIOUS_TLDS: frozenset[str] = frozenset({
    ".xyz",".top",".click",".work",".loan",".gq",".cf",".tk",".ml",".ga",
    ".biz",".pw",".cc",".icu",".vip",".monster",".buzz",".cyou",".shop",
    ".rest",".surf",".live",".agency",
})

_URL_RE = re.compile(r"(?:https?://|ftp://)[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+",
                     re.IGNORECASE)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


class ParsedURL(NamedTuple):
    url: str
    scheme: str
    host: str
    is_raw_ip: bool
    is_shortened: bool
    tld: str
    is_suspicious_tld: bool
    is_punycode: bool


def extract_urls_from_text(text: str) -> list[str]:
    if not text:
        return []
    return list(dict.fromkeys(_URL_RE.findall(text)))


def extract_urls_from_html(html: str) -> list[tuple[str, str]]:
    if not html:
        return []
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html, "lxml")
        results: list[tuple[str, str]] = []
        for tag in soup.find_all("a", href=True):
            href: str = tag.get("href", "").strip()
            text: str = tag.get_text(strip=True)
            if href and href.lower().startswith(("http://", "https://")):
                results.append((href, text))
        return results
    except Exception:
        return []


def parse_url(url: str) -> ParsedURL:
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        scheme = parsed.scheme.lower()
        is_raw_ip = bool(_IPV4_RE.match(host))
        is_shortened = host.lower() in URL_SHORTENERS
        parts = host.lower().split(".")
        tld = f".{parts[-1]}" if parts else ""
        is_suspicious_tld = tld in SUSPICIOUS_TLDS
        is_punycode = "xn--" in host.lower()
        return ParsedURL(url=url, scheme=scheme, host=host, is_raw_ip=is_raw_ip,
                         is_shortened=is_shortened, tld=tld,
                         is_suspicious_tld=is_suspicious_tld, is_punycode=is_punycode)
    except Exception:
        return ParsedURL(url=url, scheme="", host="", is_raw_ip=False,
                         is_shortened=False, tld="", is_suspicious_tld=False, is_punycode=False)


def check_anchor_mismatch(href: str, display_text: str) -> tuple[bool, str]:
    if not display_text or not href:
        return False, ""
    text_urls = extract_urls_from_text(display_text)
    href_urls = extract_urls_from_text(href)
    if text_urls and href_urls:
        href_host = parse_url(href_urls[0]).host.lower()
        text_host = parse_url(text_urls[0]).host.lower()
        if href_host and text_host and href_host != text_host:
            return True, f"Display '{text_host}' differs from href '{href_host}'"
    else:
        domain_re = re.compile(r"(?:^|[\s(])([a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)+)(?:[\s/)]|$)")
        match = domain_re.search(display_text)
        if match:
            text_domain = match.group(1).lower()
            href_parsed = parse_url(href)
            if href_parsed.host and text_domain not in href_parsed.host.lower():
                return True, f"Link shows '{text_domain}' but href points to '{href_parsed.host}'"
    return False, ""


def extract_domain(email_or_domain: str) -> str:
    if not email_or_domain:
        return ""
    addr = email_or_domain.strip().lower().strip("<>")
    if "@" in addr:
        return addr.split("@", 1)[-1].strip()
    return addr
