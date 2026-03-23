"""Security utilities: SSRF guards, filename sanitization, hashing."""
from __future__ import annotations
import hashlib
import ipaddress
import re
import unicodedata
import uuid
from pathlib import Path
from typing import Final
from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_BLOCKED_NETWORKS: Final[list] = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("169.254.169.254/32"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
]

ALLOWED_URL_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})


def is_ssrf_safe_ip(address: str) -> bool:
    try:
        addr = ipaddress.ip_address(address)
        for network in _BLOCKED_NETWORKS:
            if addr in network:
                return False
        return True
    except ValueError:
        return False


def sanitize_filename(raw: str | None) -> str | None:
    if not raw:
        return None
    name = unicodedata.normalize("NFKD", raw)
    name = Path(name).name
    name = re.sub(r"[\x00-\x1f\x7f]", "", name)
    name = re.sub(r"[^\w.\-]", "_", name)
    parts = name.rsplit(".", 1)
    if len(parts) == 2:
        stem, ext = parts
        stem = re.sub(r"\.", "_", stem)
        name = f"{stem}.{ext}"
    name = name[:64]
    return name or None


def generate_safe_storage_name(original: str | None, suffix: str = ".eml") -> str:
    base = str(uuid.uuid4())
    if original:
        safe = sanitize_filename(original)
        if safe:
            ext = Path(safe).suffix.lower()
            if ext in get_settings().allowed_email_extensions:
                return f"{base}{ext}"
    return f"{base}{suffix}"


def hash_bytes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),   # noqa: S324
        "sha1": hashlib.sha1(data).hexdigest(), # noqa: S324
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def validate_upload_size(size: int) -> None:
    max_size = get_settings().max_upload_size_bytes
    if size > max_size:
        raise ValueError(f"Upload {size:,} bytes exceeds max {max_size:,} bytes")


def validate_url_scheme(url: str) -> bool:
    url_lower = url.lower().strip()
    return any(url_lower.startswith(f"{s}://") for s in ALLOWED_URL_SCHEMES)
