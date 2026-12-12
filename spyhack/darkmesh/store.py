"""Persistent store-and-forward message database (SQLite, thread-safe)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time


class Store:
    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock, self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY, type TEXT, sender TEXT, ts INTEGER, exp INTEGER,
                    raw TEXT, received_at REAL);
                CREATE INDEX IF NOT EXISTS idx_msg_ts ON messages(ts);
                CREATE TABLE IF NOT EXISTS peers (
                    node_id TEXT PRIMARY KEY, name TEXT, enc_pub TEXT, sign_pub TEXT, last_seen REAL);
            """)

    def has(self, mid: str) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1 FROM messages WHERE id=?", (mid,)).fetchone() is not None

    def add(self, mid: str, env: dict, now: float | None = None) -> bool:
        """Insert; returns False if already known."""
        with self._lock, self._db:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO messages VALUES (?,?,?,?,?,?,?)",
                (mid, env["t"], env["from"], env["ts"], env["exp"], json.dumps(env), now or time.time()))
            return cur.rowcount == 1

    def get(self, mid: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT raw FROM messages WHERE id=?", (mid,)).fetchone()
        return json.loads(row[0]) if row else None

    def inventory(self, now: float, limit: int = 200) -> list[str]:
        with self._lock:
            rows = self._db.execute("SELECT id FROM messages WHERE exp>=? "
                                    "ORDER BY ts DESC LIMIT ?", (now, limit)).fetchall()
        return [r[0] for r in rows]

    def messages(self, types: tuple[str, ...] | None = None, now: float | None = None) -> list[dict]:
        q, args = "SELECT raw FROM messages WHERE exp>=?", [now if now is not None else time.time()]
        if types:
            q += f" AND type IN ({','.join('?' * len(types))})"
            args += list(types)
        with self._lock:
            rows = self._db.execute(q + " ORDER BY ts", args).fetchall()
        return [json.loads(r[0]) for r in rows]

    def purge_expired(self, now: float) -> int:
        with self._lock, self._db:
            return self._db.execute("DELETE FROM messages WHERE exp<?", (now,)).rowcount

    def upsert_peer(self, node_id: str, name: str, enc_pub: str, sign_pub: str, now: float) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO peers VALUES (?,?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET "
                             "name=excluded.name, enc_pub=excluded.enc_pub, last_seen=excluded.last_seen",
                             (node_id, name, enc_pub, sign_pub, now))

    def peers(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT node_id, name, enc_pub, sign_pub, last_seen FROM peers "
                                    "ORDER BY last_seen DESC").fetchall()
        return [dict(zip(("node_id", "name", "enc_pub", "sign_pub", "last_seen"), r)) for r in rows]

    def find_peer(self, name_or_id: str) -> dict | None:
        key = name_or_id.lower()
        for p in self.peers():
            if p["node_id"].startswith(key) or p["name"].lower() == key:
                return p
        return None

    def close(self) -> None:
        with self._lock:
            self._db.close()
