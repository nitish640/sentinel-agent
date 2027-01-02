"""Parse a pasted bug-bounty program scope document into ProgramRules.

Programs publish scope as prose/tables; retyping it into JSON invites
mistakes (a missed out-of-scope host is a policy violation). This parser
extracts, conservatively:

- in-scope / out-of-scope host patterns (``*.example.com``, bare hosts,
  URLs), honouring section headings and per-line negation
  ("out of scope", "excluded", "do not test", …);
- allowed / banned techniques named in the text;
- a stated rate limit ("10 requests per second", "100 req/min", …).

It never *widens* permission: hard-banned techniques stay hard-banned in
the policy engine even if a document claims to allow them, and anything
the parser cannot classify is reported under ``unparsed_hosts`` /
``notes`` for a human to review instead of being silently trusted.
Review the output before use — parsing is an aid, not authorisation.
"""
from __future__ import annotations

import re

from .policy import HARD_BANNED, REQUIRES_EXPLICIT_ALLOW, TECHNIQUE_ALIASES

_KNOWN_TECHNIQUES = sorted(
    HARD_BANNED | REQUIRES_EXPLICIT_ALLOW |
    {"idor", "xss", "sqli", "ssrf", "csrf", "rce", "xxe", "lfi", "rfi",
     "open_redirect", "clickjacking", "cors", "auth_bypass",
     "privilege_escalation", "business_logic", "api_abuse",
     "subdomain_takeover", "information_disclosure"})

_HOST_RE = re.compile(
    r"(?:https?://)?(\*\.)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d+)?(/[^\s\"'<>)\]]*)?",
    re.IGNORECASE)
_OUT_HINTS = ("out of scope", "out-of-scope", "excluded", "exclude",
              "do not test", "don't test", "not in scope", "prohibited",
              "forbidden", "not allowed", "banned", "off limits",
              "off-limits", "no testing")
_IN_HINTS = ("in scope", "in-scope", "scope", "targets", "eligible",
             "allowed", "permitted")
_BANNED_HINTS = ("banned", "prohibited", "forbidden", "not allowed",
                 "do not", "don't", "never", "excluded")
_RATE_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(?:requests?|req|hits?)?\s*(?:/|per)\s*"
    r"(second|sec|s|minute|min|hour|hr)\b", re.IGNORECASE)
# File names / version strings that look like hosts but are not targets.
_NOT_HOSTS = re.compile(r"\.(md|txt|json|py|js|html|png|jpg|pdf|zip|com\.au)$",
                        re.IGNORECASE)


def _techniques_in(line_low: str) -> list[str]:
    # Canonical names plus their common aliases ("denial of service"
    # -> dos, "phishing" -> social_engineering), so a scope document
    # using a plain-English spelling is classified, not missed.
    spellings: dict[str, list[str]] = {t: [t] for t in _KNOWN_TECHNIQUES}
    for alias, tech in TECHNIQUE_ALIASES.items():
        spellings.setdefault(tech, []).append(alias)
    found = []
    for tech in sorted(spellings):
        for name in spellings[tech]:
            variants = (name, name.replace("_", " "), name.replace("_", "-"))
            if any(re.search(rf"\b{re.escape(v)}s?\b", line_low)
                   for v in variants):
                found.append(tech)
                break
    return found


def parse_scope(text: str, name: str = "") -> dict:
    """Return a ProgramRules-shaped dict plus parser notes."""
    if not isinstance(text, str):
        raise ValueError("scope text must be a string")
    in_scope: list[str] = []
    out_scope: list[str] = []
    allowed: list[str] = []
    banned: list[str] = []
    notes: list[str] = []
    rate_per_min: int | None = None
    section = ""  # "", "in", "out" — from the most recent heading-ish line

    def add(lst: list[str], item: str) -> None:
        if item and item not in lst:
            lst.append(item)

    for raw in text.splitlines():
        # Strip list bullets/headings, but never a leading "*." wildcard
        # or a trailing "/*" path glob — those are scope, not formatting.
        line = raw.strip().strip("|").strip()
        line = re.sub(r"^(?:[-•#]+\s+|\*\s+)", "", line)
        if not line:
            continue
        low = line.lower()
        is_heading = len(line) < 80 and (raw.lstrip().startswith("#")
                                         or line.endswith(":")
                                         or low in ("in scope", "out of scope"))
        if any(h in low for h in _OUT_HINTS) and ("scope" in low or is_heading):
            section = "out"
        elif "in scope" in low or "in-scope" in low:
            section = "in"

        # Rate limit: take the strictest stated limit.
        for amount, unit in _RATE_RE.findall(low):
            per_min = float(amount) * {"s": 60, "sec": 60, "second": 60,
                                       "min": 1, "minute": 1,
                                       "hr": 1 / 60, "hour": 1 / 60}[unit.lower()]
            per_min = max(1, int(per_min))
            rate_per_min = per_min if rate_per_min is None else min(rate_per_min, per_min)

        # Techniques: classify per sentence, so "Brute force is not
        # allowed. IDOR allowed." bans one and allows the other.
        for sentence in re.split(r"[.;]", low):
            techs = _techniques_in(sentence)
            if not techs:
                continue
            if any(h in sentence for h in _BANNED_HINTS):
                for t in techs:
                    add(banned, t)
            elif any(h in sentence for h in ("allowed", "permitted", "may ",
                                              "explicitly", "in scope")):
                for t in techs:
                    if t in HARD_BANNED:
                        notes.append(
                            f"document claims to allow hard-banned '{t}'; "
                            "Sentinel keeps it hard-banned")
                        add(banned, t)  # never emit it as allowed
                    else:
                        add(allowed, t)

        # Hosts: line-level negation beats section, section beats default.
        line_out = any(h in low for h in _OUT_HINTS)
        for star, host, path in _HOST_RE.findall(line):
            host = host.lower().rstrip(".")
            if _NOT_HOSTS.search(host) or host in ("e.g", "i.e"):
                continue
            if "." not in host or host.rsplit(".", 1)[-1].isdigit():
                continue
            pattern = ("*." if star else "") + host
            if path and path != "/":
                pattern += path.rstrip(".,;")
            if line_out or section == "out":
                add(out_scope, pattern)
            elif section == "in" or star or "://" in line:
                add(in_scope, pattern)
            else:
                # Unclassified bare host: safest is out-of-scope until a
                # human confirms — never silently widen scope.
                add(out_scope, pattern)
                notes.append(f"host '{pattern}' had no scope context; "
                             "placed out-of-scope for review")

    # A host listed both ways is out (negation wins).
    in_scope = [h for h in in_scope if h not in out_scope]
    allowed = [t for t in allowed if t not in banned]
    return {
        "name": name or "parsed-scope",
        "in_scope": in_scope,
        "out_of_scope": out_scope,
        "allowed_techniques": allowed,
        "banned_techniques": banned,
        "rate_limit_per_min": rate_per_min if rate_per_min is not None else 60,
        "own_accounts_only": True,
        "notes": notes,
        "review_required": True,
    }
