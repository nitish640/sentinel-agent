"""Stdlib HTTP API + dashboard. Binds localhost by default; set
SENTINEL_API_TOKEN to require a bearer token (strongly recommended on a VPS)."""
from __future__ import annotations
import base64, hmac, json, secrets, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from . import __version__
from .agent import Sentinel
from .audit import JsonLogger
from .ratelimit import RateLimiter
from .scope_parse import parse_scope
from .config import Config
from .crypto_tools import identify_hash, hash_text, encode, decode, jwt_decode
from .dashboard import DASHBOARD_HTML
from .policy import check_action
from .external_tools import check_external_tool, list_tools
from .reverse import analyze_bytes, MAX_SAMPLE

MAX_BODY = 30_000_000  # base64 sample uploads (20 MB raw max, checked again)
TOOLS = ["chat","policy","crypto","forensics","reverse","memory","approvals","browser","voice","image","external-tools","audit","scope-parse"]

# Dashboard uses inline style/script and no external assets, so a tight
# CSP still lets it work while blocking framing and foreign origins.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'unsafe-inline'; "
        "style-src 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
        "form-action 'self'"),
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

def _str_field(data: dict, key: str, default: str = "") -> str:
    """String field or a clean 400: wrong-typed JSON (message=123) must
    not crash the handler downstream with AttributeError/TypeError."""
    value = data.get(key, default)
    if value is None: return default
    if not isinstance(value, str): raise ValueError(f"{key} must be a string")
    return value

def _rules_field(data: dict) -> dict | None:
    value = data.get("program_rules")
    if value is not None and not isinstance(value, dict):
        raise ValueError("program_rules must be an object")
    return value

def _rate_field(data: dict):
    value = data.get("rate_per_min")
    if value is not None and (isinstance(value, bool)
                              or not isinstance(value, (int, float))):
        raise ValueError("rate_per_min must be a number")
    return value

def make_handler(agent: Sentinel, config: Config):
    limiter = RateLimiter(config.http_rate_limit_per_min)
    logger = JsonLogger(level=config.log_level)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass  # structured log in _send instead
        def _send(self, code, obj, ctype="application/json", extra=None):
            body = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
            request_id = secrets.token_urlsafe(9)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for name, value in SECURITY_HEADERS.items():
                self.send_header(name, value)
            self.send_header("X-Request-Id", request_id)
            for name, value in (extra or {}).items():
                self.send_header(name, str(value))
            self.end_headers(); self.wfile.write(body)
            # Access log: method/path/status only — never headers or bodies,
            # so bearer tokens and payloads cannot leak into logs.
            logger.info("http", request_id=request_id, method=self.command,
                        path=self.path.split("?")[0], status=code,
                        client=self.client_address[0])
        def _rate_limited(self) -> bool:
            allowed, retry = limiter.allow(self.client_address[0])
            if allowed:
                return False
            self._send(429, {"error": "rate limit exceeded",
                             "retry_after_seconds": retry},
                       extra={"Retry-After": retry})
            return True
        def _method_not_allowed(self):
            self._send(405, {"error": "method not allowed"},
                       extra={"Allow": "GET, POST"})
        do_PUT = do_DELETE = do_PATCH = _method_not_allowed
        def _authed(self):
            if not config.api_token: return True
            return hmac.compare_digest(self.headers.get("Authorization", ""),
                                       f"Bearer {config.api_token}")
        def do_GET(self):
            if self._rate_limited(): return
            path = self.path.split("?")[0]
            if path == "/health":
                return self._send(200, {"status": "ok", "version": __version__})
            if path == "/version":
                return self._send(200, {"name": "sentinel-agent",
                                        "version": __version__})
            if path in ("/", "/dashboard"):
                return self._send(200, DASHBOARD_HTML, "text/html; charset=utf-8")
            if not self._authed(): return self._send(401, {"error": "unauthorized"})
            if path == "/config": return self._send(200, config.redacted())
            if path == "/api/tools": return self._send(200, {"tools": TOOLS})
            if path == "/external-tools": return self._send(200, {"tools": list_tools()})
            if path == "/memory/recent": return self._send(200, agent.memory.recent())
            if path == "/memory/facts": return self._send(200, agent.memory.facts())
            if path == "/approvals/count": return self._send(200, {"count": agent.gate.pending_count()})
            if path == "/approvals": return self._send(200, {"pending": agent.gate.pending()})
            if path == "/audit": return self._send(200, {"entries": agent.audit.recent()})
            if path == "/audit/verify": return self._send(200, agent.audit.verify())
            self._send(404, {"error": "not found"})
        def do_POST(self):
            if self._rate_limited(): return
            if not self._authed(): return self._send(401, {"error": "unauthorized"})
            try:
                length = int(self.headers.get("Content-Length", 0))
            except (TypeError, ValueError):
                return self._send(400, {"error": "invalid Content-Length"})
            if length < 0: return self._send(400, {"error": "invalid Content-Length"})
            if length > MAX_BODY: return self._send(413, {"error": "body too large"})
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "invalid JSON"})
            if not isinstance(data, dict):
                return self._send(400, {"error": "JSON object required"})
            try:
                return self._route(data)
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            except Exception:  # never drop the connection or leak internals
                logger.error("unhandled", path=self.path.split("?")[0])
                return self._send(500, {"error": "internal error"})
        def _route(self, data):
            path = self.path.split("?")[0]
            if path == "/chat":
                return self._send(200, agent.run(_str_field(data, "message"),
                    program_rules=_rules_field(data), technique=_str_field(data, "technique") or None,
                    target=_str_field(data, "target"), action=_str_field(data, "action"),
                    approval_token=_str_field(data, "approval_token")))
            if path == "/policy/check":
                d = check_action(_str_field(data, "technique"), _str_field(data, "target"),
                                 _rules_field(data), _str_field(data, "account_owner", "own"),
                                 _rate_field(data))
                return self._send(200, d.__dict__)
            if path == "/external-tools/check":
                approved = data.get("approved", False)
                if approved is not None and not isinstance(approved, bool):
                    raise ValueError("approved must be a boolean")
                return self._send(200, check_external_tool(
                    _str_field(data, "tool"), target=_str_field(data, "target"),
                    technique=_str_field(data, "technique"),
                    subject_owner=_str_field(data, "subject_owner", "other"),
                    approved=bool(approved), program_rules=_rules_field(data)))
            if path == "/policy/parse-scope":
                # Aid only: output is marked review_required and hard bans
                # still apply in check_action regardless of the document.
                return self._send(200, parse_scope(
                    _str_field(data, "text"), _str_field(data, "name")))
            if path == "/crypto/identify-hash":
                return self._send(200, {"type": identify_hash(_str_field(data, "value"))})
            if path == "/crypto/run":
                op = _str_field(data, "op"); value = _str_field(data, "value"); scheme = _str_field(data, "scheme", "base64")
                if op == "identify-hash": out = {"type": identify_hash(value)}
                elif op == "hash": out = {"sha256": hash_text(value)}
                elif op == "encode": out = {"result": encode(value, scheme)}
                elif op == "decode": out = {"result": decode(value, scheme)}
                elif op == "jwt": out = jwt_decode(value)
                else: raise ValueError(f"unknown crypto op {op}")
                return self._send(200, out)
            if path in ("/reverse/analyze", "/forensics/analyze"):
                raw = base64.b64decode(_str_field(data, "data_base64"), validate=True)
                if len(raw) > MAX_SAMPLE: raise ValueError("sample too large (20 MB max)")
                return self._send(200, analyze_bytes(raw, _str_field(data, "filename", "sample")))
            if path == "/memory/fact":
                key = _str_field(data, "key"); agent.memory.set_fact(key, _str_field(data, "value"))
                return self._send(200, {"stored": key})
            if path == "/memory/search":
                return self._send(200, agent.memory.search(_str_field(data, "query")))
            if path == "/approvals/request":
                a = agent.gate.request(_str_field(data, "action"), _str_field(data, "detail"))
                return self._send(200, {"id": a.id, "action": a.action, "status": "pending"})
            if path == "/approvals/approve":
                out = agent.gate.approve(_str_field(data, "id"))
                return self._send(200 if out else 404, out or {"error": "not found or expired"})
            if path == "/approvals/reject":
                ok = agent.gate.reject(_str_field(data, "id"))
                return self._send(200 if ok else 404, {"rejected": ok})
            self._send(404, {"error": "not found"})
    return Handler

def serve(config: Config | None = None):
    config = (config or Config.from_env()).validate()
    agent = Sentinel(config)
    for warning in config.warnings():
        agent.logger.warning("config", warning=warning)
    agent.logger.info("serve", host=config.host, port=config.port,
                      version=__version__)
    HTTPServer((config.host, config.port), make_handler(agent, config)).serve_forever()
