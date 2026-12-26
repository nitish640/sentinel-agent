"""Approval gates: public / financial / account / submit / destructive actions
need a one-time, expiring approval from the user before execution."""
from __future__ import annotations
import secrets, time
from dataclasses import dataclass, field

GATED = {"public_post", "external_send", "financial", "account_change",
         "submit_report", "destructive", "credential_use"}

@dataclass
class Approval:
    token: str
    action: str
    detail: str = ""
    expires: float = 0.0
    used: bool = False
    id: str = field(default_factory=lambda: secrets.token_urlsafe(9))

class ApprovalGate:
    def __init__(self, ttl_seconds: int = 900):
        self.ttl = ttl_seconds; self._pending: dict[str, Approval] = {}

    def needs_approval(self, action: str) -> bool:
        return action in GATED

    def request(self, action: str, detail: str = "") -> Approval:
        a = Approval(secrets.token_urlsafe(18), action, detail, time.time() + self.ttl)
        self._pending[a.token] = a; return a

    def pending(self) -> list[dict]:
        now = time.time()
        return [{"id": a.id, "action": a.action, "detail": a.detail,
                 "expires_in_seconds": max(0, int(a.expires-now))}
                for a in self._pending.values() if not a.used and a.expires > now]

    def pending_count(self) -> int:
        """Count live approvals without exposing ids, actions or details.

        For badge/polling use: a dashboard that only needs the number
        should not have to fetch (or receive) the full pending list.
        Expired/used entries are pruned so the store cannot grow stale.
        """
        now = time.time()
        live = [t for t, a in self._pending.items()
                if not a.used and a.expires > now]
        for token in set(self._pending) - set(live):
            del self._pending[token]
        return len(live)

    def approve(self, approval_id: str) -> dict | None:
        """Dashboard approval: returns the one-time token to the approving user."""
        for a in self._pending.values():
            if a.id == approval_id and not a.used and a.expires > time.time():
                return {"id": a.id, "action": a.action, "approval_token": a.token}
        return None

    def reject(self, approval_id: str) -> bool:
        for token, a in list(self._pending.items()):
            if a.id == approval_id:
                del self._pending[token]; return True
        return False

    def consume(self, token: str, action: str) -> bool:
        a = self._pending.get(token or "")
        if not a or a.used or a.action != action or time.time() > a.expires:
            return False
        a.used = True; del self._pending[token]; return True
