"""Approval gates: public / financial / account / submit / destructive actions
need a one-time, expiring approval from the user before execution."""
from __future__ import annotations
import re, secrets, time
from dataclasses import dataclass, field

GATED = {"public_post", "external_send", "financial", "account_change",
         "submit_report", "destructive", "credential_use"}

# Same canonicalisation rule as the policy engine: "public post",
# "Public-Post" and "public_post" are one gated action, so a spelling
# variant can never slip past the approval gate.
_ACTION_ALIASES = {
    "public_posting": "public_post",
    "post_publicly": "public_post",
    "send_email": "external_send",
    "send_message": "external_send",
    "external_message": "external_send",
    "financial_transaction": "financial",
    "make_payment": "financial",
    "payment": "financial",
    "account_changes": "account_change",
    "change_account": "account_change",
    "report_submission": "submit_report",
    "submit_a_report": "submit_report",
    "destructive_action": "destructive",
    "delete": "destructive",
    "deletion": "destructive",
    "use_credentials": "credential_use",
    "use_credential": "credential_use",
}

def canonical_action(action: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "_", str(action).strip().lower()).strip("_")
    name = re.sub(r"_+", "_", name)
    return _ACTION_ALIASES.get(name, name)

@dataclass
class Approval:
    token: str
    action: str
    detail: str = ""
    expires: float = 0.0
    used: bool = False
    id: str = field(default_factory=lambda: secrets.token_urlsafe(9))

class ApprovalGate:
    def __init__(self, ttl_seconds: int = 900, max_pending: int = 100):
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self.ttl = ttl_seconds
        self.max_pending = max(1, int(max_pending))
        self._pending: dict[str, Approval] = {}

    def _prune(self) -> None:
        """Drop expired/used entries so the store cannot grow stale."""
        now = time.time()
        for token in [t for t, a in self._pending.items()
                      if a.used or a.expires <= now]:
            del self._pending[token]

    def needs_approval(self, action: str) -> bool:
        return canonical_action(action) in GATED

    def request(self, action: str, detail: str = "") -> Approval:
        if not isinstance(action, str) or not action.strip():
            raise ValueError("action must be a non-empty string")
        self._prune()
        if len(self._pending) >= self.max_pending:
            raise ValueError(
                f"too many pending approvals ({self.max_pending}); "
                "approve or reject some first")
        a = Approval(secrets.token_urlsafe(18), canonical_action(action),
                     str(detail)[:500], time.time() + self.ttl)
        self._pending[a.token] = a; return a

    def pending(self) -> list[dict]:
        self._prune()
        now = time.time()
        return [{"id": a.id, "action": a.action, "detail": a.detail,
                 "expires_in_seconds": max(0, int(a.expires-now))}
                for a in self._pending.values()]

    def pending_count(self) -> int:
        """Count live approvals without exposing ids, actions or details.

        For badge/polling use: a dashboard that only needs the number
        should not have to fetch (or receive) the full pending list.
        Expired/used entries are pruned so the store cannot grow stale.
        """
        self._prune()
        return len(self._pending)

    def approve(self, approval_id: str) -> dict | None:
        """Dashboard approval: returns the one-time token to the approving user.
        Expired approvals are pruned first and can never be approved."""
        self._prune()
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
        self._prune()
        a = self._pending.get(token or "")
        if not a or a.used or a.action != canonical_action(action) \
                or time.time() > a.expires:
            return False
        a.used = True; del self._pending[token]; return True
