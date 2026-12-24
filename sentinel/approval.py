"""Approval gates: public / financial / account / submit / destructive actions
need a one-time, expiring approval from the user before execution."""
from __future__ import annotations
import secrets, time
from dataclasses import dataclass

GATED = {"public_post", "external_send", "financial", "account_change",
         "submit_report", "destructive", "credential_use"}

@dataclass
class Approval:
    token: str; action: str; detail: str; expires: float; used: bool = False

class ApprovalGate:
    def __init__(self, ttl_seconds: int = 900):
        self.ttl = ttl_seconds; self._pending: dict[str, Approval] = {}

    def needs_approval(self, action: str) -> bool:
        return action in GATED

    def request(self, action: str, detail: str = "") -> Approval:
        a = Approval(secrets.token_urlsafe(18), action, detail, time.time() + self.ttl)
        self._pending[a.token] = a; return a

    def consume(self, token: str, action: str) -> bool:
        a = self._pending.get(token or "")
        if not a or a.used or a.action != action or time.time() > a.expires:
            return False
        a.used = True; del self._pending[token]; return True
