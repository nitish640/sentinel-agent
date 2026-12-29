"""Browser tool (Playwright, optional dependency, lazy import).

Disabled unless SENTINEL_BROWSER_ENABLED=1. Blocks non-http(s) schemes and
private/loopback/metadata targets to reduce SSRF risk from prompt injection.
"""
from __future__ import annotations
import ipaddress, re
from urllib.parse import unquote, urlparse

_NUMERIC_PART = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+")

def _ipv4_part_value(part: str) -> int:
    if part[:2].lower() == "0x":
        return int(part, 16)
    if len(part) > 1 and part[0] == "0" and all(c in "01234567" for c in part):
        return int(part, 8)  # browsers read a leading zero as octal
    return int(part, 10)

def _decode_ipv4(host: str):
    """Decode inet_aton/WHATWG IPv4 forms a browser accepts but
    ipaddress.ip_address() rejects: one number (2130706433), hex
    (0x7f000001), octal parts (0177.0.0.1) and short forms (127.1) all
    mean 127.0.0.1 to Chromium, so a literal-IP check alone is an SSRF
    bypass. Returns None for ordinary hostnames."""
    parts = host.split(".")
    if len(parts) > 4 or not all(_NUMERIC_PART.fullmatch(p) for p in parts):
        return None
    values = [_ipv4_part_value(p) for p in parts]
    if any(v > 255 for v in values[:-1]) or values[-1] >= 256 ** (5 - len(values)):
        raise ValueError("private/reserved IP targets are blocked")
    addr = values[-1]
    for i, v in enumerate(values[:-1]):
        addr += v << (8 * (3 - i))
    return ipaddress.IPv4Address(addr)

def _blocked_ip(ip) -> bool:
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_unspecified or ip.is_multicast)

def validate_url(url: str) -> str:
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http(s) URLs with a host are allowed")
    # Percent-decode and drop a trailing dot: %31%32%37.0.0.1 and
    # localhost. reach the same host as 127.0.0.1 / localhost.
    host = unquote(p.hostname).lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost") \
            or host == "metadata.google.internal":
        raise ValueError("loopback/metadata targets are blocked")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = _decode_ipv4(host)
    if ip is not None and _blocked_ip(ip):
        raise ValueError("private/reserved IP targets are blocked")
    return url

class BrowserTool:
    def __init__(self, enabled: bool = False):
        self.enabled = enabled

    def fetch_text(self, url: str, timeout_ms: int = 30000) -> dict:
        validate_url(url)
        if not self.enabled:
            return {"url": url, "status": "disabled",
                    "hint": "set SENTINEL_BROWSER_ENABLED=1 and install playwright"}
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {"url": url, "status": "unavailable",
                    "hint": "pip install playwright && playwright install chromium"}
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=timeout_ms)
            result = {"url": page.url, "title": page.title(),
                      "text": page.inner_text("body")[:20000], "status": "ok"}
            browser.close()
            return result
