"""Indicator-of-compromise extraction: URLs, domains, IPs and defanging."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

URL_RE = re.compile(r"""\bhttps?://[^\s"'<>\)\]]+""", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RECEIVED_IP_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga",
    "work", "support", "rest", "cam", "icu", "monster", "live",
}


def extract_urls(*texts: str) -> list[str]:
    seen: dict[str, None] = {}
    for text in texts:
        for url in URL_RE.findall(text or ""):
            seen.setdefault(url.rstrip(".,;:!?'\""), None)
    return list(seen)


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def registered_domain(host: str) -> str:
    """Approximate the registrable domain (last two labels, three for common
    second-level ccTLDs such as .co.uk). Good enough for triage; use
    ``tldextract`` if you need Public Suffix List accuracy."""
    parts = [p for p in host.lower().split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "gov", "ac", "net"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def public_ips_from_received(received: list[str]) -> list[str]:
    ips: dict[str, None] = {}
    for header in received:
        for ip in RECEIVED_IP_RE.findall(header):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_global:
                ips.setdefault(ip, None)
    return list(ips)


def defang(value: str) -> str:
    """Make an indicator safe to paste into tickets and chat."""
    return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
