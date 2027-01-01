"""Structured JSON logging with secret redaction + tamper-evident audit chain.

Two jobs, both zero-dependency and original:

1. ``redact()`` / ``JsonLogger`` — log lines are single-line JSON; values
   under secret-looking keys (token/key/secret/password/authorization/…)
   and bearer-token / api-key shaped substrings are replaced before they
   can reach a log file. Redaction is defence in depth: callers should
   still never pass secrets, but a stray one must not persist.

2. ``AuditChain`` — an append-only, hash-chained evidence log. Each entry
   commits to the previous entry's SHA-256, so editing, deleting or
   reordering a past entry breaks verification (``verify()`` /
   ``sentinel audit verify <file>``). Entries are redacted on the way in.
   Optionally mirrored to a JSONL file; the in-memory chain always runs.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import threading
import time

_SECRET_KEY = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|authorization|credential|"
    r"private[_-]?key|session|cookie)", re.IGNORECASE)
_SECRET_VALUE = re.compile(
    r"(Bearer\s+\S+|sk-[A-Za-z0-9_-]{8,}|github_pat_\S+|ghp_[A-Za-z0-9]{8,}|"
    r"AKIA[0-9A-Z]{12,})")
REDACTED = "***redacted***"
GENESIS = "0" * 64


def redact(value):
    """Deep-copy ``value`` with secret-looking keys/values replaced."""
    if isinstance(value, dict):
        return {k: (REDACTED if _SECRET_KEY.search(str(k)) and v not in ("", None)
                    else redact(v))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _SECRET_VALUE.sub(REDACTED, value)
    return value


class JsonLogger:
    """Minimal structured logger: one JSON object per line, redacted."""

    LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40}

    def __init__(self, level: str = "info", stream=None):
        self.level = self.LEVELS.get(str(level).lower(), 20)
        self.stream = stream if stream is not None else sys.stderr
        self._lock = threading.Lock()

    def log(self, level: str, event: str, **fields) -> dict | None:
        if self.LEVELS.get(level, 20) < self.level:
            return None
        record = {"ts": round(time.time(), 3), "level": level, "event": event}
        record.update(redact(fields))
        line = json.dumps(record, default=str, sort_keys=True)
        with self._lock:
            try:
                self.stream.write(line + "\n")
                self.stream.flush()
            except Exception:
                pass  # logging must never crash the agent
        return record

    def info(self, event: str, **fields):
        return self.log("info", event, **fields)

    def warning(self, event: str, **fields):
        return self.log("warning", event, **fields)

    def error(self, event: str, **fields):
        return self.log("error", event, **fields)


def _entry_hash(prev_hash: str, seq: int, ts: float, event: str, data: dict) -> str:
    payload = json.dumps(
        {"prev": prev_hash, "seq": seq, "ts": ts, "event": event, "data": data},
        default=str, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


class AuditChain:
    """Append-only hash-chained audit/evidence log (redacted entries)."""

    def __init__(self, path: str = "", max_entries: int = 1000):
        self.path = path or ""
        self.max_entries = max(10, int(max_entries))
        self._entries: list[dict] = []
        self._lock = threading.Lock()
        if self.path:
            self._load()

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        self._entries.append(json.loads(line))
        except (OSError, ValueError):
            # A corrupt/unreadable audit file must not stop the agent;
            # verify() will report the chain state honestly.
            self._entries = self._entries[-self.max_entries:]

    def append(self, event: str, **data) -> dict:
        with self._lock:
            prev = self._entries[-1]["hash"] if self._entries else GENESIS
            seq = (self._entries[-1]["seq"] + 1) if self._entries else 1
            ts = round(time.time(), 3)
            clean = redact(data)
            entry = {"seq": seq, "ts": ts, "event": str(event), "data": clean,
                     "prev": prev,
                     "hash": _entry_hash(prev, seq, ts, str(event), clean)}
            self._entries.append(entry)
            if len(self._entries) > self.max_entries:
                # Keep the chain verifiable after trimming: the first kept
                # entry still names its (dropped) predecessor hash, and
                # verify() anchors on it instead of GENESIS.
                self._entries = self._entries[-self.max_entries:]
            if self.path:
                try:
                    with open(self.path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, default=str) + "\n")
                except OSError:
                    pass  # evidence mirror is best-effort; chain lives in RAM
            return dict(entry)

    def recent(self, limit: int = 50) -> list[dict]:
        limit = max(0, min(int(limit), self.max_entries))
        return [dict(e) for e in self._entries[-limit:]] if limit else []

    def verify(self) -> dict:
        return verify_entries(self._entries)


def verify_entries(entries: list[dict]) -> dict:
    """Recompute the chain. Returns {ok, entries, first_bad_seq?}."""
    prev = None
    for i, entry in enumerate(entries):
        try:
            expected_prev = GENESIS if i == 0 and entry["seq"] == 1 else prev
            if expected_prev is not None and entry["prev"] != expected_prev:
                return {"ok": False, "entries": len(entries),
                        "first_bad_seq": entry.get("seq"),
                        "reason": "prev hash does not match previous entry"}
            digest = _entry_hash(entry["prev"], entry["seq"], entry["ts"],
                                 entry["event"], entry["data"])
            if digest != entry["hash"]:
                return {"ok": False, "entries": len(entries),
                        "first_bad_seq": entry.get("seq"),
                        "reason": "entry hash mismatch (edited entry?)"}
        except (KeyError, TypeError) as exc:
            return {"ok": False, "entries": len(entries),
                    "first_bad_seq": entry.get("seq") if isinstance(entry, dict) else None,
                    "reason": f"malformed entry: {exc}"}
        prev = entry["hash"]
    return {"ok": True, "entries": len(entries)}


def verify_file(path: str) -> dict:
    entries = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
    except OSError as exc:
        return {"ok": False, "entries": 0, "reason": f"cannot read file: {exc}"}
    except ValueError as exc:
        return {"ok": False, "entries": len(entries),
                "reason": f"invalid JSONL: {exc}"}
    return verify_entries(entries)
