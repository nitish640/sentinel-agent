"""Stdlib HTTP API. Binds localhost by default; set SENTINEL_API_TOKEN to
require a bearer token (strongly recommended on a VPS)."""
from __future__ import annotations
import hmac, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from .agent import Sentinel
from .config import Config
from .crypto_tools import identify_hash
from .policy import check_action

MAX_BODY = 1_000_000

def make_handler(agent: Sentinel, config: Config):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
        def _authed(self):
            if not config.api_token: return True
            return hmac.compare_digest(self.headers.get("Authorization", ""),
                                       f"Bearer {config.api_token}")
        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"status": "ok", "version": "0.1.0"})
            if not self._authed(): return self._send(401, {"error": "unauthorized"})
            if self.path == "/config":
                return self._send(200, config.redacted())
            if self.path == "/memory/recent":
                return self._send(200, agent.memory.recent())
            self._send(404, {"error": "not found"})
        def do_POST(self):
            if not self._authed(): return self._send(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY: return self._send(413, {"error": "body too large"})
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "invalid JSON"})
            if self.path == "/chat":
                return self._send(200, agent.run(data.get("message", ""),
                    program_rules=data.get("program_rules"), technique=data.get("technique"),
                    target=data.get("target", ""), action=data.get("action", ""),
                    approval_token=data.get("approval_token", "")))
            if self.path == "/policy/check":
                d = check_action(data.get("technique", ""), data.get("target", ""),
                                 data.get("program_rules"), data.get("account_owner", "own"),
                                 data.get("rate_per_min"))
                return self._send(200, d.__dict__)
            if self.path == "/crypto/identify-hash":
                return self._send(200, {"type": identify_hash(data.get("value", ""))})
            self._send(404, {"error": "not found"})
    return Handler

def serve(config: Config | None = None):
    config = config or Config.from_env()
    agent = Sentinel(config)
    HTTPServer((config.host, config.port), make_handler(agent, config)).serve_forever()
