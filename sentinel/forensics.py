"""Lightweight forensics: file identity, strings, log summary. Read-only."""
from __future__ import annotations
import hashlib, os, re
from collections import Counter
from pathlib import Path
from .crypto_tools import entropy

MAGIC = [(b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"),
         (b"%PDF", "PDF"), (b"PK\x03\x04", "ZIP/Office"), (b"\x7fELF", "ELF executable"),
         (b"MZ", "PE executable"), (b"\x1f\x8b", "gzip")]

def file_report(path: str) -> dict:
    p = Path(path); data = p.read_bytes(); st = p.stat()
    kind = next((name for magic, name in MAGIC if data.startswith(magic)), "unknown")
    return {"path": str(p), "size": st.st_size, "type": kind,
            "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(),
            "entropy": round(entropy(data), 3), "modified": st.st_mtime}

def extract_strings(path: str, min_len: int = 4, limit: int = 200) -> list[str]:
    data = Path(path).read_bytes()
    return [s.decode() for s in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)][:limit]

def log_summary(path: str) -> dict:
    text = Path(path).read_text(errors="replace")
    ips = Counter(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
    statuses = Counter(re.findall(r'"\s(\d{3})\s', text))
    return {"lines": text.count("\n") + 1, "top_ips": ips.most_common(10),
            "status_codes": dict(statuses)}
