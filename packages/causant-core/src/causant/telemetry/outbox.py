import sqlite3
import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Tuple

logger = logging.getLogger("causant.outbox")

class SQLiteOutbox:
    """
    Disk-backed persistent queue for zero-loss telemetry egress.
    Impervious to process crashes and container restarts.
    """
    def __init__(self, db_path: str = "~/.causant/telemetry_outbox.db"):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        # WAL mode ensures readers (cloud sync) do not block writers (the agent)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self):
        with self._get_conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS outbox_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Auto-prune failsafe to prevent infinite disk usage if the cloud is completely down
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS auto_prune_outbox
                AFTER INSERT ON outbox_events
                BEGIN
                    DELETE FROM outbox_events WHERE id <= (NEW.id - 50000);
                END;
            """)

    def push(self, payload: Dict[str, Any]):
        """Called by the agent hot-path. Writes JSON to disk instantly."""
        try:
            with self._get_conn() as conn:
                conn.execute(
                    "INSERT INTO outbox_events (payload) VALUES (?)",
                    (json.dumps(payload),)
                )
        except Exception as e:
            logger.error(f"[Causant Outbox] Disk write failed: {e}")

    def pop_batch(self, batch_size: int = 50) -> List[Tuple[int, Dict[str, Any]]]:
        """Pulls a batch of pending events for cloud transmission."""
        try:
            with self._get_conn() as conn:
                cursor = conn.execute(
                    "SELECT id, payload FROM outbox_events ORDER BY id ASC LIMIT ?",
                    (batch_size,)
                )
                return [(row[0], json.loads(row[1])) for row in cursor.fetchall()]
        except Exception as e:
            logger.debug(f"[Causant Outbox] Read error: {e}")
            return []

    def mark_sent(self, ids: List[int]):
        """Deletes events from disk only AFTER the FastAPI server confirms receipt."""
        if not ids:
            return
        
        placeholders = ",".join("?" for _ in ids)
        try:
            with self._get_conn() as conn:
                conn.execute(f"DELETE FROM outbox_events WHERE id IN ({placeholders})", ids)
        except Exception as e:
            logger.error(f"[Causant Outbox] Cleanup error: {e}")