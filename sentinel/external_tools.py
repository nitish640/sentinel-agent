"""Gated registry for well-known external security tools.

Sentinel does NOT install, bundle, copy, or run these tools. This module is
metadata + a policy gate only: it answers "would this use be allowed, denied,
or approval-required?" so a user who chooses to run a tool themselves, on
their own machine, stays inside written authorization. Actual execution, if
ever added, must go through the approval queue and the policy engine.

Rules encoded here:
- OSINT-on-people tools (username/email dossier tools): default DENY.
  The only allowed path is a self-check of your OWN username/email with
  explicit approval. Other people's data is hard-banned.
- Internet-device search (Shodan-style): requires an API key from the
  environment (never stored here) and an in-scope, approved target.
- Automated pentest agents (HexStrike/Shannon-style): only inside an
  approved scope, through the approval queue, and hard-banned techniques
  (DoS, social engineering, credential stuffing, other users' data,
  payment-processor testing) stay blocked even then.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from .policy import HARD_BANNED, Decision, ProgramRules, check_action

# Verdicts returned by check_external_tool.
ALLOW = "allow"
DENY = "deny"
APPROVAL_REQUIRED = "approval_required"


@dataclass(frozen=True)
class ExternalTool:
    name: str
    category: str               # osint_people | device_search | pentest_automation
    risk_level: str             # low | medium | high | critical
    requires_authorization: bool
    allowed_use: str
    banned_use: str
    requires_api_key_env: str | None = None   # env var NAME only, never a value
    installed: bool = False     # Sentinel never installs these
    executed_by_sentinel: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "risk_level": self.risk_level,
            "requires_authorization": self.requires_authorization,
            "allowed_use": self.allowed_use,
            "banned_use": self.banned_use,
            "requires_api_key_env": self.requires_api_key_env,
            "installed": self.installed,
            "executed_by_sentinel": self.executed_by_sentinel,
        }


REGISTRY: dict[str, ExternalTool] = {
    "maigret": ExternalTool(
        name="maigret",
        category="osint_people",
        risk_level="high",
        requires_authorization=True,
        allowed_use="Self-check of your own username only, with explicit approval",
        banned_use="Dossiers/profiling of other people; any other person's accounts or data",
    ),
    "holehe": ExternalTool(
        name="holehe",
        category="osint_people",
        risk_level="high",
        requires_authorization=True,
        allowed_use="Self-check of your own email only, with explicit approval",
        banned_use="Checking other people's emails/accounts; account enumeration of others",
    ),
    "shodan": ExternalTool(
        name="shodan",
        category="device_search",
        risk_level="medium",
        requires_authorization=True,
        allowed_use="Recon of in-scope, approved targets you are authorised to assess",
        banned_use="Scanning/exploiting devices outside written scope; other users' systems",
        requires_api_key_env="SHODAN_API_KEY",
    ),
    "hexstrike": ExternalTool(
        name="hexstrike",
        category="pentest_automation",
        risk_level="critical",
        requires_authorization=True,
        allowed_use="Automated testing only inside an approved scope, via the approval queue",
        banned_use="Out-of-scope targets and every hard-banned technique",
    ),
    "shannon": ExternalTool(
        name="shannon",
        category="pentest_automation",
        risk_level="critical",
        requires_authorization=True,
        allowed_use="AI pentesting only inside an approved scope, via the approval queue",
        banned_use="Out-of-scope targets and every hard-banned technique",
    ),
}


def list_tools() -> list[dict]:
    """Registry metadata. Contains no keys and no executable paths."""
    return [tool.to_dict() for tool in REGISTRY.values()]


def _norm(value: str) -> str:
    return value.strip().lower().replace(" ", "_").replace("-", "_")


def check_external_tool(
    tool: str,
    *,
    target: str = "",
    technique: str = "",
    subject_owner: str = "other",   # own | test | other  (default: safest)
    approved: bool = False,         # explicit approval already granted?
    program_rules: ProgramRules | dict | None = None,
    env: dict | None = None,
) -> dict:
    """Return {verdict, allowed, requires_approval, reason, tool}.

    verdict is allow / deny / approval_required. This never runs anything.
    """
    key = _norm(tool)
    meta = REGISTRY.get(key)
    if meta is None:
        return _result(DENY, f"unknown external tool '{tool}'; not in the gated registry", None)

    tech = _norm(technique) if technique else ""
    if tech and tech in HARD_BANNED:
        return _result(DENY, f"{tech} is hard-banned, including via external tools", meta)

    if meta.category == "osint_people":
        if subject_owner not in ("own", "test"):
            return _result(
                DENY,
                f"{meta.name} on other people is denied by default; "
                "only an own-username/own-email self-check may proceed",
                meta,
            )
        if not approved:
            return _result(
                APPROVAL_REQUIRED,
                f"{meta.name} self-check requires explicit approval first",
                meta,
            )
        return _result(ALLOW, f"{meta.name} own-account self-check, approved", meta)

    if meta.category == "device_search":
        environ = os.environ if env is None else env
        if meta.requires_api_key_env and not environ.get(meta.requires_api_key_env):
            return _result(
                DENY,
                f"{meta.name} requires {meta.requires_api_key_env} in the environment "
                "(env only, never stored or logged)",
                meta,
            )
        if not target:
            return _result(DENY, f"{meta.name} requires a specific in-scope target", meta)
        decision = check_action(
            tech or "automated_scanning", target, program_rules,
            account_owner="own" if subject_owner in ("own", "test") else "none",  # target authorization comes from scope+approval
        )
        if not decision.allowed:
            return _result(DENY, decision.reason, meta)
        if not approved:
            return _result(
                APPROVAL_REQUIRED,
                f"{meta.name} lookup of an in-scope target requires approval first",
                meta,
            )
        return _result(ALLOW, f"{meta.name} in-scope target, approved", meta)

    if meta.category == "pentest_automation":
        if not target:
            return _result(
                DENY, f"{meta.name} requires a specific target inside an approved scope", meta)
        decision: Decision = check_action(
            tech or "automated_scanning", target, program_rules,
            account_owner="own" if subject_owner in ("own", "test") else "none",  # target authorization comes from scope+approval
        )
        if not decision.allowed:
            return _result(DENY, decision.reason, meta)
        if not approved:
            return _result(
                APPROVAL_REQUIRED,
                f"{meta.name} automation must go through the approval queue first",
                meta,
            )
        return _result(ALLOW, f"{meta.name} inside approved scope, approved", meta)

    return _result(DENY, f"no policy defined for category '{meta.category}'", meta)


def _result(verdict: str, reason: str, meta: ExternalTool | None) -> dict:
    return {
        "verdict": verdict,
        "allowed": verdict == ALLOW,
        "requires_approval": verdict == APPROVAL_REQUIRED,
        "reason": reason,
        "tool": meta.to_dict() if meta else None,
        "executed": False,
    }
