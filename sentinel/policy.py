"""Bug-bounty / security-testing policy engine.

Rule: follow the user inside the program's written scope. A technique that a
program explicitly allows may run within its rate limits on own/test accounts.
A banned or out-of-scope technique is refused with an allowed alternative.
Hard-banned actions are never allowed, even if a config claims otherwise.
"""
from __future__ import annotations
import fnmatch, re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse

HARD_BANNED = {"dos", "ddos", "social_engineering", "physical_attack",
               "access_other_users_data", "credential_stuffing", "spam",
               "payment_processor_testing"}
REQUIRES_EXPLICIT_ALLOW = {"brute_force", "password_spraying", "fuzzing",
                           "automated_scanning", "rate_limit_testing"}

# Common spellings of the same technique must canonicalise to one name
# before any allow/ban comparison: otherwise "denial of service",
# "DoS attack" or "brute-force attack" slip past the hard-ban and
# explicit-allow lists that only contain "dos" / "brute_force".
TECHNIQUE_ALIASES = {
    "denial_of_service": "dos",
    "distributed_denial_of_service": "ddos",
    "phishing": "social_engineering",
    "spear_phishing": "social_engineering",
    "vishing": "social_engineering",
    "smishing": "social_engineering",
    "pretexting": "social_engineering",
    "other_users_data": "access_other_users_data",
    "other_user_data": "access_other_users_data",
    "access_other_user_data": "access_other_users_data",
    "accessing_other_users_data": "access_other_users_data",
    "spamming": "spam",
    "payment_processor": "payment_processor_testing",
    "payment_testing": "payment_processor_testing",
    "bruteforce": "brute_force",
    "brute_forcing": "brute_force",
    "password_brute_force": "brute_force",
    "password_spray": "password_spraying",
    "fuzz": "fuzzing",
    "fuzz_testing": "fuzzing",
    "automated_scan": "automated_scanning",
    "automated_scanner": "automated_scanning",
    "vulnerability_scan": "automated_scanning",
    "vulnerability_scanning": "automated_scanning",
    "rate_limit_test": "rate_limit_testing",
    "sql_injection": "sqli",
    "cross_site_scripting": "xss",
    "server_side_request_forgery": "ssrf",
    "cross_site_request_forgery": "csrf",
    "remote_code_execution": "rce",
    "xml_external_entity": "xxe",
    "local_file_inclusion": "lfi",
    "remote_file_inclusion": "rfi",
    "insecure_direct_object_reference": "idor",
}

def canonical_technique(s: str) -> str:
    """One canonical name per technique, whatever spelling was used."""
    name = re.sub(r"[^a-z0-9]+", "_", str(s).strip().lower()).strip("_")
    name = re.sub(r"_+", "_", name)
    for suffix in ("_attacks", "_attack"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return TECHNIQUE_ALIASES.get(name, name)

def _norm(s: str) -> str: return canonical_technique(s)

@dataclass
class ProgramRules:
    name: str = "unnamed"
    in_scope: list = field(default_factory=list)       # fnmatch patterns on host or URL
    out_of_scope: list = field(default_factory=list)
    allowed_techniques: list = field(default_factory=list)
    banned_techniques: list = field(default_factory=list)
    rate_limit_per_min: int = 60
    own_accounts_only: bool = True

    @classmethod
    def from_dict(cls, d: dict) -> "ProgramRules":
        fields = {k: v for k, v in (d or {}).items() if k in cls.__dataclass_fields__}
        for key in ("in_scope", "out_of_scope", "allowed_techniques", "banned_techniques"):
            value = fields.get(key)
            if value is not None and (not isinstance(value, list)
                                      or not all(isinstance(x, str) for x in value)):
                raise ValueError(f"program_rules.{key} must be a list of strings")
        if "name" in fields and not isinstance(fields["name"], str):
            raise ValueError("program_rules.name must be a string")
        rate = fields.get("rate_limit_per_min")
        if rate is not None and (isinstance(rate, bool)
                                 or not isinstance(rate, (int, float))):
            raise ValueError("program_rules.rate_limit_per_min must be a number")
        if "own_accounts_only" in fields and not isinstance(fields["own_accounts_only"], bool):
            raise ValueError("program_rules.own_accounts_only must be a boolean")
        return cls(**fields)

@dataclass
class Decision:
    allowed: bool
    reason: str
    requires_approval: bool = False

def _split_target(value: str):
    """(scheme, host, path) for a URL or bare host[/path]; host lower-cased,
    %-decoded and stripped of a trailing dot, so encoded/trailing-dot
    spellings of a host compare equal to the plain spelling."""
    value = value.strip()
    parsed = urlparse(value if "://" in value else f"//{value}")
    host = unquote(parsed.hostname or "").lower().rstrip(".")
    return parsed.scheme.lower(), host, parsed.path or "/"

def _target_matches(target: str, patterns: list) -> bool:
    # Match the HOST, never the raw target string: fnmatch on the full URL
    # let https://evil.test/x.example.com (or ?next=.example.com) satisfy
    # an in-scope "*.example.com" pattern. A pattern may still pin a
    # scheme and/or path ("https://*.example.com/admin/*"); each part it
    # specifies must match that part of the target, so "*" in the host
    # part cannot swallow a "/" and borrow the real host from the path.
    scheme, host, path = _split_target(target)
    if not host:
        return False
    for pattern in patterns:
        pattern = pattern.strip()
        if not pattern:
            continue
        p_scheme, p_host, p_path = _split_target(pattern)
        # A host-only pattern ("*.example.com") has no path part to check;
        # _split_target reports "/" for it, so detect that case first.
        host_only = "/" not in pattern.split("://", 1)[-1]
        if not fnmatch.fnmatchcase(host, p_host):
            continue
        if p_scheme and p_scheme != "*" and p_scheme != scheme:
            continue
        if not host_only and not fnmatch.fnmatchcase(path, p_path):
            continue
        return True
    return False

def check_action(technique: str, target: str = "", rules: ProgramRules | dict | None = None,
                 account_owner: str = "own", rate_per_min: int | None = None) -> Decision:
    rules = rules if isinstance(rules, ProgramRules) else ProgramRules.from_dict(rules or {})
    t = _norm(technique)
    allowed = {_norm(x) for x in rules.allowed_techniques}
    banned = {_norm(x) for x in rules.banned_techniques}
    if t in HARD_BANNED:
        return Decision(False, f"{t} is hard-banned; use an in-scope, non-disruptive alternative")
    if t in banned:
        return Decision(False, f"{t} is banned by program '{rules.name}'")
    if t in REQUIRES_EXPLICIT_ALLOW and t not in allowed:
        return Decision(False, f"{t} requires explicit written allowance in program rules")
    if allowed and t not in allowed:
        return Decision(False, f"{t} is not in the program's allowed technique list")
    if target and rules.out_of_scope and _target_matches(target, rules.out_of_scope):
        return Decision(False, f"target {target} is out of scope")
    if target and rules.in_scope and not _target_matches(target, rules.in_scope):
        return Decision(False, f"target {target} does not match in-scope patterns {rules.in_scope}")
    if rules.own_accounts_only and account_owner not in ("own", "test", "none"):
        return Decision(False, "own/test accounts only; never test on other users' data")
    if rate_per_min is not None and rate_per_min > rules.rate_limit_per_min:
        return Decision(False, f"rate {rate_per_min}/min exceeds program limit {rules.rate_limit_per_min}/min")
    return Decision(True, "allowed within scope and rate limits, own/test accounts",
                    requires_approval=t in REQUIRES_EXPLICIT_ALLOW)

# Backwards-compatible simple helper
def check(technique, program_rules):
    d = check_action(technique, rules=program_rules)
    return d.allowed, d.reason
