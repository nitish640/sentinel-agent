"""Browser tool (Playwright, optional dependency, lazy import).

Disabled unless SENTINEL_BROWSER_ENABLED=1. Blocks non-http(s) schemes and
private/loopback/metadata targets to reduce SSRF risk from prompt injection.
"""
from __future__ import annotations
import ipaddress
from urllib.parse import urlparse

def validate_url(url: str) -> str:
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http(s) URLs with a host are allowed")
    host = p.hostname.lower()
    if host in ("localhost", "metadata.google.internal"):
        raise ValueError("loopback/metadata targets are blocked")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError("private/reserved IP targets are blocked")
    except ValueError as e:
        if "blocked" in str(e): raise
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
