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
from .reverse import analyze_bytes, MAX_SAMPLE

MAX_BODY = 30_000_000  # base64 sample uploads (20 MB raw max, checked again)
TOOLS = ["chat","policy","crypto","forensics","reverse","memory","approvals","browser","voice","image"]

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
                return self._send(200, agent.run(data.get("message", ""),
                    program_rules=data.get("program_rules"), technique=data.get("technique"),
                    target=data.get("target", ""), action=data.get("action", ""),
                    approval_token=data.get("approval_token", "")))
            if path == "/policy/check":
                d = check_action(data.get("technique", ""), data.get("target", ""),
                                 data.get("program_rules"), data.get("account_owner", "own"),
                                 data.get("rate_per_min"))
                return self._send(200, d.__dict__)
            if path == "/crypto/identify-hash":
                return self._send(200, {"type": identify_hash(data.get("value", ""))})
            if path == "/crypto/run":
                op, value, scheme = data.get("op",""), data.get("value",""), data.get("scheme","base64")
                if op == "identify-hash": out = {"type": identify_hash(value)}
                elif op == "hash": out = {"sha256": hash_text(value)}
                elif op == "encode": out = {"result": encode(value, scheme)}
                elif op == "decode": out = {"result": decode(value, scheme)}
                elif op == "jwt": out = jwt_decode(value)
                else: raise ValueError(f"unknown crypto op {op}")
                return self._send(200, out)
            if path in ("/reverse/analyze", "/forensics/analyze"):
                raw = base64.b64decode(data.get("data_base64",""), validate=True)
                if len(raw) > MAX_SAMPLE: raise ValueError("sample too large (20 MB max)")
                return self._send(200, analyze_bytes(raw, data.get("filename","sample")))
            if path == "/memory/fact":
                agent.memory.set_fact(data.get("key",""), data.get("value",""))
                return self._send(200, {"stored": data.get("key","")})
            if path == "/memory/search":
                return self._send(200, agent.memory.search(data.get("query","")))
            if path == "/approvals/request":
                a = agent.gate.request(data.get("action",""), data.get("detail",""))
                return self._send(200, {"id": a.id, "action": a.action, "status": "pending"})
            if path == "/approvals/approve":
                out = agent.gate.approve(data.get("id",""))
                return self._send(200 if out else 404, out or {"error": "not found or expired"})
            if path == "/approvals/reject":
                ok = agent.gate.reject(data.get("id",""))
                return self._send(200 if ok else 404, {"rejected": ok})
            self._send(404, {"error": "not found"})
    return Handler

def serve(config: Config | None = None):
    config = config or Config.from_env()
    agent = Sentinel(config)
    HTTPServer((config.host, config.port), make_handler(agent, config)).serve_forever()
