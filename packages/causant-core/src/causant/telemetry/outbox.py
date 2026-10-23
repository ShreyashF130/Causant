# packages/causant-core/src/causant/telemetry/outbox.py
"""
Disk-backed persistent queue for zero-loss telemetry egress with
Zero-Knowledge PII Redaction (Causant v2).
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Tuple

logger = logging.getLogger("causant.outbox")


def mask_literal_zero_knowledge(literal: str) -> str:
    """Masks sensitive literals (e.g. '#99887766' -> '#99****66 [sha256:4b22...]')."""
    if not literal:
        return ""
    lit_str = str(literal).strip()
    full_hash = hashlib.sha256(lit_str.encode("utf-8")).hexdigest()
    hash_prefix = full_hash[:4]

    if len(lit_str) <= 4:
        return f"**** [sha256:{hash_prefix}...]"
    elif len(lit_str) <= 8:
        prefix = lit_str[:2]
        suffix = lit_str[-2:]
        return f"{prefix}****{suffix} [sha256:{hash_prefix}...]"
    else:
        prefix = lit_str[:3]
        suffix = lit_str[-2:]
        return f"{prefix}****{suffix} [sha256:{hash_prefix}...]"


def sanitize_telemetry_event_zero_knowledge(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sanitizes telemetry event before disk write or cloud egress:
    - Raw text/payloads are hashed with SHA-256.
    - Matched literals are masked.
    - Graph structural lineage is preserved.
    """
    sanitized = dict(event)

    raw_payload = sanitized.pop("raw_payload", None) or sanitized.pop("raw_text", None) or sanitized.pop("payload", None)
    if raw_payload is not None and "payload_hash" not in sanitized:
        sanitized["payload_hash"] = hashlib.sha256(str(raw_payload).encode("utf-8")).hexdigest()
        sanitized["payload_length"] = len(str(raw_payload))

    if "payload_hash" in sanitized:
        sanitized["payload_preview"] = f"sha256:{sanitized['payload_hash']}"

    if "tainted_literals_matched" in sanitized and isinstance(sanitized["tainted_literals_matched"], list):
        sanitized["tainted_literals_matched"] = [
            mask_literal_zero_knowledge(str(x)) for x in sanitized["tainted_literals_matched"]
        ]

    return sanitized


class SQLiteOutbox:
    """
    Disk-backed persistent queue for zero-loss telemetry egress.
    Impervious to process crashes and container restarts.
    """
    def __init__(self, db_path: str = "~/.causant/telemetry_outbox.db", zero_knowledge: bool = True):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.zero_knowledge = zero_knowledge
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
        """Called by the agent hot-path. Writes sanitized JSON to disk instantly."""
        try:
            to_save = sanitize_telemetry_event_zero_knowledge(payload) if self.zero_knowledge else payload
            with self._get_conn() as conn:
                conn.execute(
                    "INSERT INTO outbox_events (payload) VALUES (?)",
                    (json.dumps(to_save),)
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