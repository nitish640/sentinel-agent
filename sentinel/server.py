"""Stdlib HTTP API + dashboard. Binds localhost by default; set
SENTINEL_API_TOKEN to require a bearer token (strongly recommended on a VPS)."""
from __future__ import annotations
import base64, hmac, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from .agent import Sentinel
from .config import Config
from .crypto_tools import identify_hash, hash_text, encode, decode, jwt_decode
from .dashboard import DASHBOARD_HTML
from .policy import check_action
from .external_tools import check_external_tool, list_tools
from .reverse import analyze_bytes, MAX_SAMPLE

MAX_BODY = 30_000_000  # base64 sample uploads (20 MB raw max, checked again)
TOOLS = ["chat","policy","crypto","forensics","reverse","memory","approvals","browser","voice","image","external-tools"]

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
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, obj, ctype="application/json"):
            body = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers(); self.wfile.write(body)
        def _authed(self):
            if not config.api_token: return True
            return hmac.compare_digest(self.headers.get("Authorization", ""),
                                       f"Bearer {config.api_token}")
        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/health":
                return self._send(200, {"status": "ok", "version": "0.2.0"})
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
            self._send(404, {"error": "not found"})
        def do_POST(self):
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
    config = config or Config.from_env()
    agent = Sentinel(config)
    HTTPServer((config.host, config.port), make_handler(agent, config)).serve_forever()
