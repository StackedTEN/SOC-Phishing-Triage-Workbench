"""Optional threat intelligence enrichment service.

ALL operations here are disabled by default.
NO indicator is submitted without analyst_confirmed=True in the request.
All outbound calls use SSRF guards and explicit timeouts.
"""
from __future__ import annotations
import socket
import urllib.parse
from typing import Any
import httpx
from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import is_ssrf_safe_ip, validate_url_scheme
from app.schemas.case import Finding

logger = get_logger(__name__)


def _resolve_and_check(hostname: str) -> None:
    """DNS-resolve hostname and block if it resolves to a private/reserved range."""
    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            ip = sockaddr[0]
            if not is_ssrf_safe_ip(ip):
                raise ValueError(f"Resolved {hostname} → {ip} which is in a blocked range")
    except socket.gaierror as e:
        raise ValueError(f"DNS resolution failed for {hostname}: {e}") from e


def _check_api_url_safe(url: str) -> None:
    if not validate_url_scheme(url):
        raise ValueError(f"Unsafe URL scheme: {url}")
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname:
        _resolve_and_check(parsed.hostname)


def _get_client(timeout: int) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(connect=5.0, read=float(timeout), write=5.0, pool=5.0),
        follow_redirects=False,
    )


class VirusTotalAdapter:
    def __init__(self) -> None:
        s = get_settings()
        if not s.enable_virustotal:
            raise RuntimeError("VirusTotal disabled (ENABLE_VIRUSTOTAL=false)")
        if not s.virustotal_api_key:
            raise RuntimeError("VIRUSTOTAL_API_KEY not configured")
        self._key = s.virustotal_api_key
        self._base = s.virustotal_api_base.rstrip("/")
        self._timeout = s.enrichment_timeout_seconds

    def _headers(self) -> dict[str, str]:
        return {"x-apikey": self._key, "Accept": "application/json"}

    async def lookup_url(self, url: str) -> dict[str, Any]:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        endpoint = f"{self._base}/urls/{url_id}"
        _check_api_url_safe(endpoint)
        async with _get_client(self._timeout) as client:
            resp = await client.get(endpoint, headers=self._headers())
            resp.raise_for_status()
            return self._summarize(resp.json(), "url", url)

    async def lookup_hash(self, file_hash: str) -> dict[str, Any]:
        endpoint = f"{self._base}/files/{file_hash}"
        _check_api_url_safe(endpoint)
        async with _get_client(self._timeout) as client:
            resp = await client.get(endpoint, headers=self._headers())
            resp.raise_for_status()
            return self._summarize(resp.json(), "file", file_hash)

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        endpoint = f"{self._base}/domains/{domain}"
        _check_api_url_safe(endpoint)
        async with _get_client(self._timeout) as client:
            resp = await client.get(endpoint, headers=self._headers())
            resp.raise_for_status()
            return self._summarize(resp.json(), "domain", domain)

    @staticmethod
    def _summarize(data: dict[str, Any], ioc_type: str, ioc_value: str) -> dict[str, Any]:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal = stats.get("malicious", 0)
        sus = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0
        permalink = (data.get("data", {}).get("links", {}).get("self")
                     or f"https://www.virustotal.com/gui/{ioc_type}/{ioc_value}")
        summary = (f"VirusTotal: {mal} malicious, {sus} suspicious out of {total} engines"
                   if total > 0 else "VirusTotal: no analysis results available")
        return {"service": "virustotal", "malicious_count": mal, "suspicious_count": sus,
                "total_engines": total, "summary": summary, "permalink": permalink}


class URLScanAdapter:
    def __init__(self) -> None:
        s = get_settings()
        if not s.enable_urlscan:
            raise RuntimeError("URLScan disabled (ENABLE_URLSCAN=false)")
        if not s.urlscan_api_key:
            raise RuntimeError("URLSCAN_API_KEY not configured")
        self._key = s.urlscan_api_key
        self._base = s.urlscan_api_base.rstrip("/")
        self._timeout = s.enrichment_timeout_seconds

    def _headers(self) -> dict[str, str]:
        return {"API-Key": self._key, "Content-Type": "application/json", "Accept": "application/json"}

    async def submit_url(self, url: str) -> dict[str, Any]:
        endpoint = f"{self._base}/scan/"
        _check_api_url_safe(endpoint)
        payload = {"url": url, "visibility": "private", "tags": ["phishing-triage"]}
        async with _get_client(self._timeout) as client:
            resp = await client.post(endpoint, json=payload, headers=self._headers())
        if resp.status_code == 400:
            msg = resp.json().get("message", "Bad request")
            return {"service": "urlscan", "status": "error",
                    "summary": f"URLScan rejected: {msg}", "permalink": None}
        resp.raise_for_status()
        data = resp.json()
        scan_id = data.get("uuid", "")
        result_url = data.get("result", f"https://urlscan.io/result/{scan_id}/")
        return {"service": "urlscan", "status": "submitted",
                "summary": f"URLScan private scan submitted. Results at: {result_url}",
                "permalink": result_url, "scan_id": scan_id}


async def run_enrichment(indicator_type: str, indicator_value: str,
                          service: str) -> dict[str, Any]:
    """Execute a single lookup. Only called after analyst_confirmed=True validated."""
    logger.info("enrichment_started", service=service, indicator_type=indicator_type,
                indicator_preview=indicator_value[:40])
    if service == "virustotal":
        adapter = VirusTotalAdapter()
        if indicator_type == "url":
            return await adapter.lookup_url(indicator_value)
        elif indicator_type in ("hash_sha256", "hash_md5"):
            return await adapter.lookup_hash(indicator_value)
        elif indicator_type == "domain":
            return await adapter.lookup_domain(indicator_value)
        else:
            raise ValueError(f"Unsupported indicator type for VT: {indicator_type}")
    elif service == "urlscan":
        if indicator_type != "url":
            raise ValueError("URLScan only supports URL indicators")
        return await URLScanAdapter().submit_url(indicator_value)
    else:
        raise ValueError(f"Unknown service: {service}")


def get_enrichment_config() -> dict[str, Any]:
    """Return current service availability for UI display."""
    s = get_settings()
    return {
        "services": [
            {"service": "virustotal", "enabled": s.enable_virustotal,
             "configured": bool(s.virustotal_api_key), "label": "VirusTotal",
             "description": "Look up URLs, file hashes, and domains against VirusTotal."},
            {"service": "urlscan", "enabled": s.enable_urlscan,
             "configured": bool(s.urlscan_api_key), "label": "URLScan.io",
             "description": "Submit URLs for deep scan (private visibility required)."},
        ],
        "any_available": (s.enable_virustotal and bool(s.virustotal_api_key))
                          or (s.enable_urlscan and bool(s.urlscan_api_key)),
    }
