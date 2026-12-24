"""SQLite long-term memory: messages + facts. Local file only."""
from __future__ import annotations
import os, sqlite3, time
from pathlib import Path

class Memory:
    def __init__(self, db_path: str = "data/sentinel.db"):
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(db_path, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.executescript("""
        CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, ts REAL, role TEXT, content TEXT);
        CREATE TABLE IF NOT EXISTS facts(id INTEGER PRIMARY KEY, ts REAL, key TEXT UNIQUE, value TEXT);
        """)
        self.con.commit()

    def add_message(self, role: str, content: str) -> int:
        cur = self.con.execute("INSERT INTO messages(ts,role,content) VALUES(?,?,?)", (time.time(), role, content))
        self.con.commit(); return int(cur.lastrowid)

    def recent(self, limit: int = 20) -> list[dict]:
        rows = self.con.execute("SELECT * FROM messages ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in reversed(rows)]

    def search(self, query: str, limit: int = 20) -> list[dict]:
        rows = self.con.execute("SELECT * FROM messages WHERE content LIKE ? ORDER BY id DESC LIMIT ?",
                                (f"%{query}%", limit)).fetchall()
        return [dict(r) for r in rows]

    def set_fact(self, key: str, value: str) -> None:
        self.con.execute("INSERT INTO facts(ts,key,value) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET ts=excluded.ts,value=excluded.value",
                         (time.time(), key, value)); self.con.commit()

    def get_fact(self, key: str):
        r = self.con.execute("SELECT value FROM facts WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    def facts(self, limit: int = 100) -> list[dict]:
        rows = self.con.execute("SELECT key,value,ts FROM facts ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def forget(self, query: str) -> int:
        cur = self.con.execute("DELETE FROM messages WHERE content LIKE ?", (f"%{query}%",))
        self.con.commit(); return cur.rowcount

    def close(self): self.con.close()
