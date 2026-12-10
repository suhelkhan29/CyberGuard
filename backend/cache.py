"""Phase 5: SQLite cache for feed verdicts, so repeated URLs don't use up API limits."""
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Optional

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "cache.db"
TTL_SECONDS = 6 * 3600  # verdicts older than this are checked again


class FeedCache:
    def __init__(self, path=DEFAULT_DB, ttl: int = TTL_SECONDS):
        self.path = Path(path)
        self.ttl = ttl
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS feed_cache "
                "(url TEXT PRIMARY KEY, payload TEXT NOT NULL, stored_at REAL NOT NULL)"
            )
            db.commit()

    def get(self, url: str, now: Optional[float] = None) -> Optional[dict]:
        now = time.time() if now is None else now
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT payload, stored_at FROM feed_cache WHERE url = ?", (url,)
            ).fetchone()
        if row is None:
            return None
        payload, stored_at = row
        if now - stored_at > self.ttl:
            return None
        return json.loads(payload)

    def put(self, url: str, payload: dict, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(
                "INSERT OR REPLACE INTO feed_cache (url, payload, stored_at) VALUES (?, ?, ?)",
                (url, json.dumps(payload), now),
            )
            db.commit()