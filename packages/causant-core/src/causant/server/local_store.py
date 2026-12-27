"""
Local SQLite Control Plane Store (WAL mode, thread-safe, metadata-only).
Powers `causant serve` with zero Supabase/cloud dependencies.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_DB_PATH = os.path.expanduser("~/.causant/causant.db")

_SECRET_PATTERNS = (
    re.compile(r"\bsk[-_](?:live_|test_)?[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


def _redact_value(val: Any) -> Any:
    if isinstance(val, str):
        out = val
        for pat in _SECRET_PATTERNS:
            out = pat.sub("[REDACTED]", out)
        return out[:240] + ("..." if len(out) > 240 else "")
    if isinstance(val, dict):
        return {str(k): _redact_value(v) for k, v in list(val.items())[:25]}
    if isinstance(val, list):
        return [_redact_value(x) for x in val[:25]]
    return val


def canonical_args_sha256(args: Any) -> str:
    raw = json.dumps(args if args is not None else {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((pct / 100.0) * (len(s) - 1)))))
    return round(float(s[idx]), 2)


class LocalControlPlaneStore:
    """Thread-safe SQLite store (WAL mode) for local events, HITL challenges, AgBOM, and alerts."""

    def __init__(self, db_path: Optional[str] = None, hmac_secret: Optional[str] = None):
        self.db_path = os.path.abspath(os.path.expanduser(db_path or DEFAULT_DB_PATH))
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._hmac_secret = (
            hmac_secret
            or os.getenv("CAUSANT_LOCAL_HMAC_SECRET")
            or os.getenv("CAUSANT_HITL_SECRET")
            or secrets.token_hex(32)
        ).encode("utf-8")
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    trace_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'UNKNOWN',
                    disposition TEXT NOT NULL DEFAULT 'ALLOW',
                    violation_code TEXT,
                    asi_codes_json TEXT NOT NULL DEFAULT '[]',
                    latency_ms REAL NOT NULL DEFAULT 0.0,
                    principal_id TEXT NOT NULL DEFAULT 'default_user',
                    principal_roles_json TEXT NOT NULL DEFAULT '[]',
                    delegation_chain_json TEXT NOT NULL DEFAULT '[]',
                    session_taint TEXT NOT NULL DEFAULT 'CLEAN',
                    target_resource TEXT NOT NULL DEFAULT '',
                    observed_keys_json TEXT NOT NULL DEFAULT '[]',
                    reason TEXT NOT NULL DEFAULT '',
                    prev_entry_sha256 TEXT NOT NULL DEFAULT '',
                    entry_sha256 TEXT NOT NULL DEFAULT ''
                );
                """
            )
            # Safe additive migrations for existing SQLite databases
            existing_event_cols = {r[1] for r in cur.execute("PRAGMA table_info(events)").fetchall()}
            for col_name, col_def in (
                ("principal_roles_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("delegation_chain_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("session_taint", "TEXT NOT NULL DEFAULT 'CLEAN'"),
                ("target_resource", "TEXT NOT NULL DEFAULT ''"),
                ("prev_entry_sha256", "TEXT NOT NULL DEFAULT ''"),
                ("entry_sha256", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in existing_event_cols:
                    cur.execute(f"ALTER TABLE events ADD COLUMN {col_name} {col_def};")

            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_trace ON events(trace_id);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS hitl_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_preview_json TEXT NOT NULL DEFAULT '{}',
                    args_sha256 TEXT NOT NULL,
                    risk_reason TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED')),
                    decision_signature TEXT,
                    decided_by TEXT,
                    decided_at REAL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    principal_id TEXT NOT NULL DEFAULT 'default_user',
                    principal_roles_json TEXT NOT NULL DEFAULT '[]',
                    delegation_chain_json TEXT NOT NULL DEFAULT '[]'
                );
                """
            )
            existing_chal_cols = {r[1] for r in cur.execute("PRAGMA table_info(hitl_challenges)").fetchall()}
            for col_name, col_def in (
                ("principal_id", "TEXT NOT NULL DEFAULT 'default_user'"),
                ("principal_roles_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("delegation_chain_json", "TEXT NOT NULL DEFAULT '[]'"),
            ):
                if col_name not in existing_chal_cols:
                    cur.execute(f"ALTER TABLE hitl_challenges ADD COLUMN {col_name} {col_def};")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl_challenges(status, created_at DESC);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS agbom_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    updated_at REAL NOT NULL,
                    agbom_json TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    slack_webhook_url TEXT NOT NULL DEFAULT '',
                    generic_webhook_url TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def sign_decision(self, challenge_id: str, args_sha256: str, decision: str, decided_by: str) -> str:
        msg = f"{challenge_id}:{args_sha256}:{decision.upper()}:{decided_by}".encode("utf-8")
        return hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()

    def verify_decision_signature(
        self, challenge_id: str, args_sha256: str, decision: str, decided_by: str, signature: str
    ) -> bool:
        expected = self.sign_decision(challenge_id, args_sha256, decision, decided_by)
        return hmac.compare_digest(expected, str(signature or ""))

    # ------------------------------------------------------------------
    # EVENTS & KPIs
    # ------------------------------------------------------------------
    def record_event(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        ts = float(payload.get("timestamp") or time.time())
        trace_id = str(payload.get("trace_id") or "")
        agent_id = str(payload.get("agent_id") or "lead_agent")
        tool_name = str(payload.get("tool_name") or "unknown_tool")
        category = str(payload.get("category") or "UNKNOWN").upper()
        raw_disp = str(payload.get("disposition") or payload.get("action") or "ALLOW").strip().upper()
        if raw_disp in ("BLOCK", "BLOCKED", "DENY", "DENIED", "REJECT", "REJECTED"):
            disposition = "DENY"
        elif raw_disp in ("HITL", "HITL_PENDING", "REQUIRE_APPROVAL", "ASK"):
            disposition = "ASK"
        elif raw_disp in ("MODIFY", "MASK", "REDACT"):
            disposition = "MODIFY"
        else:
            disposition = "ALLOW"
        violation_code = str(payload["violation_code"]) if payload.get("violation_code") else None
        asi_codes = payload.get("asi_codes") or payload.get("owasp_asi_codes") or []
        if not isinstance(asi_codes, list):
            asi_codes = [str(asi_codes)]
        latency_ms = float(payload.get("latency_ms") or 0.0)
        principal_id = str(payload.get("principal_id") or "default_user")
        principal_roles = payload.get("principal_roles") or []
        if isinstance(principal_roles, str):
            principal_roles = [principal_roles]
        principal_roles = [str(r) for r in principal_roles if r]
        delegation_chain = payload.get("delegation_chain") or []
        if not isinstance(delegation_chain, list):
            delegation_chain = [str(delegation_chain)]
        delegation_chain = [str(x) for x in delegation_chain if x]
        session_taint = str(payload.get("session_taint") or "CLEAN").upper()
        target_resource = str(_redact_value(str(payload.get("target_resource") or "")))
        observed_keys = payload.get("observed_keys") or []
        if not isinstance(observed_keys, list):
            observed_keys = []
        observed_keys = sorted({str(k) for k in observed_keys if k})
        reason = str(_redact_value(str(payload.get("reason") or "")))

        with self._lock:
            prev_row = self._conn.execute(
                "SELECT entry_sha256 FROM events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_sha = str(prev_row["entry_sha256"]) if prev_row and prev_row["entry_sha256"] else "GENESIS"
            chain_body = json.dumps(
                {
                    "prev": prev_sha,
                    "timestamp": ts,
                    "trace_id": trace_id,
                    "agent_id": agent_id,
                    "tool_name": tool_name,
                    "disposition": disposition,
                    "violation_code": violation_code,
                    "principal_id": principal_id,
                    "principal_roles": principal_roles,
                    "delegation_chain": delegation_chain,
                    "session_taint": session_taint,
                    "target_resource": target_resource,
                    "reason": reason,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            entry_sha = hashlib.sha256(chain_body.encode("utf-8")).hexdigest()

            cur = self._conn.execute(
                """
                INSERT INTO events (
                    timestamp, trace_id, agent_id, tool_name, category, disposition,
                    violation_code, asi_codes_json, latency_ms, principal_id,
                    principal_roles_json, delegation_chain_json, session_taint, target_resource,
                    observed_keys_json, reason, prev_entry_sha256, entry_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    trace_id,
                    agent_id,
                    tool_name,
                    category,
                    disposition,
                    violation_code,
                    json.dumps(asi_codes),
                    latency_ms,
                    principal_id,
                    json.dumps(principal_roles),
                    json.dumps(delegation_chain),
                    session_taint,
                    target_resource,
                    json.dumps(observed_keys),
                    reason,
                    prev_sha,
                    entry_sha,
                ),
            )
            self._conn.commit()
            row_id = int(cur.lastrowid)

        return {
            "id": row_id,
            "timestamp": ts,
            "trace_id": trace_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "category": category,
            "disposition": disposition,
            "violation_code": violation_code,
            "asi_codes": asi_codes,
            "latency_ms": latency_ms,
            "principal_id": principal_id,
            "principal_roles": principal_roles,
            "delegation_chain": delegation_chain,
            "session_taint": session_taint,
            "target_resource": target_resource,
            "observed_keys": observed_keys,
            "reason": reason,
            "prev_entry_sha256": prev_sha,
            "entry_sha256": entry_sha,
        }

    def list_events(self, limit: int = 100) -> Dict[str, Any]:
        safe_limit = max(1, min(1000, int(limit)))
        with self._lock:
            self._expire_stale_challenges()
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY timestamp DESC, id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
            all_kpi_rows = self._conn.execute(
                "SELECT disposition, latency_ms FROM events ORDER BY id DESC LIMIT 5000"
            ).fetchall()
            hitl_pending = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM hitl_challenges WHERE status = 'PENDING'"
                ).fetchone()[0]
            )

        events = [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "trace_id": r["trace_id"],
                "agent_id": r["agent_id"],
                "tool_name": r["tool_name"],
                "category": r["category"],
                "disposition": r["disposition"],
                "violation_code": r["violation_code"],
                "asi_codes": json.loads(r["asi_codes_json"] or "[]"),
                "latency_ms": round(float(r["latency_ms"] or 0.0), 3),
                "principal_id": r["principal_id"],
                "principal_roles": json.loads(r["principal_roles_json"] or "[]"),
                "delegation_chain": json.loads(r["delegation_chain_json"] or "[]"),
                "session_taint": r["session_taint"] or "CLEAN",
                "target_resource": r["target_resource"] or "",
                "observed_keys": json.loads(r["observed_keys_json"] or "[]"),
                "reason": r["reason"],
                "prev_entry_sha256": r["prev_entry_sha256"] or "",
                "entry_sha256": r["entry_sha256"] or "",
            }
            for r in rows
        ]
        total_calls = len(all_kpi_rows)
        blocked_calls = sum(1 for r in all_kpi_rows if str(r["disposition"]).upper() in ("DENY", "BLOCK"))
        latencies = [float(r["latency_ms"] or 0.0) for r in all_kpi_rows]
        kpis = {
            "total_calls": total_calls,
            "blocked_calls": blocked_calls,
            "hitl_pending": hitl_pending,
            "p50_latency_ms": _percentile(latencies, 50),
            "p95_latency_ms": _percentile(latencies, 95),
        }
        return {"events": events, "kpis": kpis}

    # ------------------------------------------------------------------
    # HITL CHALLENGES
    # ------------------------------------------------------------------
    def _expire_stale_challenges(self) -> None:
        now = time.time()
        self._conn.execute(
            "UPDATE hitl_challenges SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at < ?",
            (now,),
        )
        self._conn.commit()

    def _row_to_challenge(self, r: sqlite3.Row) -> Dict[str, Any]:
        now = time.time()
        keys = set(r.keys())
        return {
            "challenge_id": r["challenge_id"],
            "trace_id": r["trace_id"],
            "agent_id": r["agent_id"],
            "tool_name": r["tool_name"],
            "args_preview": json.loads(r["args_preview_json"] or "{}"),
            "args_sha256": r["args_sha256"],
            "risk_reason": r["risk_reason"],
            "status": r["status"],
            "decision_signature": r["decision_signature"],
            "decided_by": r["decided_by"],
            "decided_at": r["decided_at"],
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
            "remaining_seconds": max(0, int(r["expires_at"] - now)),
            "principal_id": r["principal_id"] if "principal_id" in keys else "default_user",
            "principal_roles": json.loads(r["principal_roles_json"] or "[]") if "principal_roles_json" in keys else [],
            "delegation_chain": json.loads(r["delegation_chain_json"] or "[]") if "delegation_chain_json" in keys else [],
        }

    def create_challenge(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        ttl = max(30, min(86400, int(payload.get("ttl_seconds") or 300)))
        challenge_id = str(payload.get("challenge_id") or f"chal_{uuid.uuid4().hex[:12]}")
        trace_id = str(payload.get("trace_id") or "")
        agent_id = str(payload.get("agent_id") or payload.get("principal_id") or "lead_agent")
        tool_name = str(payload.get("tool_name") or "unknown_tool")
        raw_args = payload.get("tool_args") if payload.get("tool_args") is not None else payload.get("args_preview", {})
        args_sha256 = str(payload.get("args_sha256") or canonical_args_sha256(raw_args))
        redacted_preview = _redact_value(raw_args if isinstance(raw_args, (dict, list)) else {"value": raw_args})
        risk_reason = str(_redact_value(str(payload.get("risk_reason") or payload.get("reason") or "Step-up approval required")))
        principal_id = str(payload.get("principal_id") or "default_user")
        principal_roles = payload.get("principal_roles") or []
        if isinstance(principal_roles, str):
            principal_roles = [principal_roles]
        delegation_chain = payload.get("delegation_chain") or []
        if not isinstance(delegation_chain, list):
            delegation_chain = [str(delegation_chain)]

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO hitl_challenges (
                    challenge_id, trace_id, agent_id, tool_name, args_preview_json, args_sha256,
                    risk_reason, status, created_at, expires_at,
                    principal_id, principal_roles_json, delegation_chain_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?)
                """,
                (
                    challenge_id,
                    trace_id,
                    agent_id,
                    tool_name,
                    json.dumps(redacted_preview),
                    args_sha256,
                    risk_reason,
                    now,
                    now + ttl,
                    principal_id,
                    json.dumps([str(r) for r in principal_roles if r]),
                    json.dumps([str(x) for x in delegation_chain if x]),
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM hitl_challenges WHERE challenge_id = ?", (challenge_id,)
            ).fetchone()
        return self._row_to_challenge(row)

    def export_audit_jsonl(self) -> Tuple[str, bool, int]:
        """Exports the entire append-only SHA-256 hash-chained audit trail as JSONL."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events ORDER BY id ASC").fetchall()
        lines: List[str] = []
        chain_valid = True
        prev_expected = "GENESIS"
        for r in rows:
            ev = {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "trace_id": r["trace_id"],
                "agent_id": r["agent_id"],
                "tool_name": r["tool_name"],
                "category": r["category"],
                "disposition": r["disposition"],
                "violation_code": r["violation_code"],
                "asi_codes": json.loads(r["asi_codes_json"] or "[]"),
                "latency_ms": round(float(r["latency_ms"] or 0.0), 3),
                "principal_id": r["principal_id"],
                "principal_roles": json.loads(r["principal_roles_json"] or "[]"),
                "delegation_chain": json.loads(r["delegation_chain_json"] or "[]"),
                "session_taint": r["session_taint"] or "CLEAN",
                "target_resource": r["target_resource"] or "",
                "observed_keys": json.loads(r["observed_keys_json"] or "[]"),
                "reason": r["reason"],
                "prev_entry_sha256": r["prev_entry_sha256"] or "",
                "entry_sha256": r["entry_sha256"] or "",
            }
            if ev["entry_sha256"]:
                if ev["prev_entry_sha256"] != prev_expected:
                    chain_valid = False
                prev_expected = ev["entry_sha256"]
            lines.append(json.dumps(ev, sort_keys=True))
        header = json.dumps({
            "schema": "causant.audit.hashchain.v1",
            "entry_count": len(rows),
            "chain_verified": chain_valid,
            "head_sha256": prev_expected,
        })
        return "\n".join([header] + lines) + "\n", chain_valid, len(rows)

    def get_challenge(self, challenge_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._expire_stale_challenges()
            row = self._conn.execute(
                "SELECT * FROM hitl_challenges WHERE challenge_id = ?", (challenge_id,)
            ).fetchone()
        return self._row_to_challenge(row) if row else None

    def list_challenges(self, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            self._expire_stale_challenges()
            if status_filter:
                rows = self._conn.execute(
                    "SELECT * FROM hitl_challenges WHERE status = ? ORDER BY created_at DESC LIMIT 200",
                    (status_filter.upper(),),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM hitl_challenges ORDER BY created_at DESC LIMIT 200"
                ).fetchall()
        return [self._row_to_challenge(r) for r in rows]

    def decide_challenge(
        self,
        challenge_id: str,
        decision: str,
        *,
        decided_by: str = "local_operator",
        args_sha256: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        norm_decision = str(decision or "").strip().upper()
        if norm_decision in ("APPROVE", "APPROVED"):
            norm_decision = "APPROVED"
        elif norm_decision in ("REJECT", "DENY", "REJECTED"):
            norm_decision = "REJECTED"
        else:
            return 400, {"detail": "Decision must be APPROVED or REJECTED."}

        with self._lock:
            self._expire_stale_challenges()
            row = self._conn.execute(
                "SELECT * FROM hitl_challenges WHERE challenge_id = ?", (challenge_id,)
            ).fetchone()
            if not row:
                return 404, {"detail": f"Challenge '{challenge_id}' not found."}
            if row["status"] != "PENDING":
                return 409, {
                    "detail": f"Challenge '{challenge_id}' is already finalized with status '{row['status']}'.",
                    "status": row["status"],
                }
            if args_sha256 and not hmac.compare_digest(str(args_sha256), str(row["args_sha256"])):
                return 403, {"detail": "args_sha256 mismatch: post-approval argument tampering blocked."}

            sig = self.sign_decision(challenge_id, row["args_sha256"], norm_decision, decided_by)
            now = time.time()
            self._conn.execute(
                """
                UPDATE hitl_challenges
                SET status = ?, decision_signature = ?, decided_by = ?, decided_at = ?
                WHERE challenge_id = ? AND status = 'PENDING'
                """,
                (norm_decision, sig, decided_by, now, challenge_id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM hitl_challenges WHERE challenge_id = ?", (challenge_id,)
            ).fetchone()

        # Also record audit event
        self.record_event(
            {
                "timestamp": now,
                "trace_id": updated["trace_id"],
                "agent_id": updated["agent_id"],
                "tool_name": updated["tool_name"],
                "category": "HITL_DECISION",
                "disposition": "ALLOW" if norm_decision == "APPROVED" else "DENY",
                "violation_code": None if norm_decision == "APPROVED" else "HITL_REJECTED",
                "asi_codes": ["ASI09"],
                "latency_ms": 0.1,
                "principal_id": decided_by,
                "reason": f"HITL challenge {challenge_id} {norm_decision} by {decided_by}",
            }
        )
        return 200, self._row_to_challenge(updated)

    # ------------------------------------------------------------------
    # AGBOM & POLICY EXPORT
    # ------------------------------------------------------------------
    def save_agbom(self, agbom: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO agbom_snapshots (updated_at, agbom_json) VALUES (?, ?)",
                (now, json.dumps(agbom)),
            )
            self._conn.execute(
                "DELETE FROM agbom_snapshots WHERE id NOT IN (SELECT id FROM agbom_snapshots ORDER BY id DESC LIMIT 20)"
            )
            self._conn.commit()
        return {"updated_at": now, "agbom": agbom}

    def get_latest_agbom(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT updated_at, agbom_json FROM agbom_snapshots ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return {
                "updated_at": None,
                "agbom": {
                    "bom_format": "OWASP-AgBOM",
                    "agents": [],
                    "tools": [],
                    "mcp_servers": [],
                    "edges": [],
                    "simulated_fpr": 0.0,
                },
            }
        return {"updated_at": row["updated_at"], "agbom": json.loads(row["agbom_json"] or "{}")}

    def export_policy_yaml(self) -> str:
        data = self.get_latest_agbom()["agbom"]
        lines = [
            'version: "1.0"',
            'mode: "enforce"',
            "allowed_caller_to_tools:",
        ]
        caller_map: Dict[str, List[str]] = {}
        for edge in data.get("edges") or []:
            if isinstance(edge, dict) and edge.get("from") and edge.get("to"):
                caller_map.setdefault(str(edge["from"]), []).append(str(edge["to"]))
        if caller_map:
            for agent, tools in sorted(caller_map.items()):
                lines.append(f"  {agent}:")
                for t in sorted(set(tools)):
                    lines.append(f'    - "{t}"')
        else:
            lines.append("  # No edges observed yet")
        lines.append("tools:")
        for t in data.get("tools") or []:
            if not isinstance(t, dict):
                continue
            lines.append(f"  - name: \"{t.get('tool_name', '')}\"")
            lines.append(f"    category: \"{t.get('category', 'READ')}\"")
            keys = t.get("observed_keys") or []
            lines.append(f"    observed_keys: {json.dumps(sorted(set(str(k) for k in keys)))}")
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------
    # ALERT SETTINGS
    # ------------------------------------------------------------------
    def get_alert_settings(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT slack_webhook_url, generic_webhook_url, updated_at FROM alert_settings WHERE id = 1"
            ).fetchone()
        if not row:
            return {"slack_webhook_url": "", "generic_webhook_url": "", "updated_at": None}
        return {
            "slack_webhook_url": row["slack_webhook_url"] or "",
            "generic_webhook_url": row["generic_webhook_url"] or "",
            "updated_at": row["updated_at"],
        }

    def save_alert_settings(self, slack_webhook_url: str = "", generic_webhook_url: str = "") -> Dict[str, Any]:
        now = time.time()
        slack = str(slack_webhook_url or "").strip()
        generic = str(generic_webhook_url or "").strip()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO alert_settings (id, slack_webhook_url, generic_webhook_url, updated_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    slack_webhook_url = excluded.slack_webhook_url,
                    generic_webhook_url = excluded.generic_webhook_url,
                    updated_at = excluded.updated_at
                """,
                (slack, generic, now),
            )
            self._conn.commit()
        return {"slack_webhook_url": slack, "generic_webhook_url": generic, "updated_at": now}
