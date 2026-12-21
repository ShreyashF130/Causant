# packages/causant-core/src/causant/security/hitl_gate.py
"""
Cryptographic Out-of-Band Human-in-the-Loop (HITL) Step-Up Approval Gate.

Provides tamper-proof, single-use, time-bound (TTL) cryptographic challenges
for high-impact actions (destructive admin, large financial transfers, grey-zone risk).
Guarantees:
1. Strict post-approval argument verification (detects post-approval argument tampering).
2. Deterministic DAG Saga Rollback when a challenge is rejected or expires.
3. Out-of-band single-use consumption.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union
from causant.state.backend import StateBackend, resolve_store_backend

logger = logging.getLogger("causant.security.hitl_gate")

STEP_UP_HITL_REQUIRED = "STEP_UP_HITL_REQUIRED"
DEFAULT_HITL_TEST_SECRET = "causant_deterministic_hitl_secret_2026_test_key_32b"
_DEFAULT_PROCESS_HITL_SECRET = DEFAULT_HITL_TEST_SECRET


@dataclass
class HITLApprovalChallenge:
    """
    Tamper-proof cryptographic challenge bound to a specific trace, tool, and canonical arguments.
    """
    challenge_id: str
    trace_id: str
    tool_name: str
    tool_args: Dict[str, Any]
    canonical_args_json: str
    principal_id: str
    created_at: float
    expires_at: float
    challenge_hash: str
    status: str = "PENDING"  # "PENDING", "APPROVED", "REJECTED", "EXPIRED", "TAMPERED"
    node_id: Optional[str] = None
    approver_id: Optional[str] = None
    decision: Optional[str] = None
    consumed: bool = False
    ttl_seconds: int = 300
    metadata: Dict[str, Any] = field(default_factory=dict)

    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    def to_dict(self) -> Dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "trace_id": self.trace_id,
            "node_id": self.node_id or self.metadata.get("node_id"),
            "tool_name": self.tool_name,
            "tool_args": self.tool_args,
            "canonical_args_json": self.canonical_args_json,
            "principal_id": self.principal_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "challenge_hash": self.challenge_hash,
            "status": self.status,
            "approver_id": self.approver_id,
            "decision": self.decision,
            "consumed": self.consumed,
            "ttl_seconds": self.ttl_seconds,
            "metadata": self.metadata
        }


class CryptographicHITLGate:
    """
    Cryptographic Out-of-Band Human-in-the-Loop Step-Up Approval Gate.
    """
    def __init__(
        self,
        secret_key: Optional[str] = None,
        default_ttl_seconds: int = 300,
        dcpg_store: Optional[Any] = None,
        financial_threshold: float = 50000.0,
        grey_zone_min: float = 0.35,
        grey_zone_max: float = 0.70,
        backend: Optional[StateBackend] = None,
    ):
        env_secret = (
            secret_key
            or os.getenv("CAUSANT_HITL_SECRET")
            or os.getenv("CAUSANT_SECRET")
            or os.getenv("CAUSANT_HMAC_SECRET")
            or os.getenv("CAUSANT_SECRET_KEY")
        )
        is_prod = os.getenv("CAUSANT_ENV", "").strip().lower() in ("prod", "production")
        if not env_secret:
            if is_prod:
                raise RuntimeError(
                    "CAUSANT_HITL_SECRET (or CAUSANT_HMAC_SECRET) must be configured when CAUSANT_ENV=production."
                )
            logger.warning(
                "[HITL Gate] CAUSANT_HITL_SECRET is unset; falling back to default development secret."
            )
            env_secret = DEFAULT_HITL_TEST_SECRET
        self.secret_key = env_secret
        self.default_ttl_seconds = default_ttl_seconds
        self.dcpg_store = dcpg_store
        self.financial_threshold = financial_threshold
        self.grey_zone_min = grey_zone_min
        self.grey_zone_max = grey_zone_max
        self._backend: StateBackend = resolve_store_backend(backend)
        self._challenges: Dict[str, HITLApprovalChallenge] = {}
        self.decision_ledger: Dict[str, Any] = {}

    def _sync_challenge_to_backend(self, ch: HITLApprovalChallenge) -> None:
        ttl = max(60.0, float(ch.ttl_seconds) + 60.0)
        self._backend.set(f"hitl_challenge:{ch.challenge_id}", ch.to_dict(), ttl_seconds=ttl)

    def _hydrate_challenge_from_dict(self, raw: Dict[str, Any]) -> HITLApprovalChallenge:
        return HITLApprovalChallenge(
            challenge_id=str(raw["challenge_id"]),
            trace_id=str(raw["trace_id"]),
            tool_name=str(raw["tool_name"]),
            tool_args=dict(raw.get("tool_args") or {}),
            canonical_args_json=str(raw.get("canonical_args_json") or "{}"),
            principal_id=str(raw.get("principal_id") or "system"),
            created_at=float(raw.get("created_at", time.time())),
            expires_at=float(raw.get("expires_at", time.time())),
            challenge_hash=str(raw.get("challenge_hash", "")),
            status=str(raw.get("status", "PENDING")),
            node_id=raw.get("node_id"),
            approver_id=raw.get("approver_id"),
            decision=raw.get("decision"),
            consumed=bool(raw.get("consumed", False)),
            ttl_seconds=int(raw.get("ttl_seconds", 300)),
            metadata=dict(raw.get("metadata") or {}),
        )

    def get_decision_receipt(self, challenge_id: str) -> Optional[Any]:
        rec = self.decision_ledger.get(challenge_id)
        if rec is not None:
            return rec
        raw = self._backend.get(f"hitl_decision:{challenge_id}")
        if isinstance(raw, dict):
            rec = type("DecisionReceipt", (), raw)()
            self.decision_ledger[challenge_id] = rec
            return rec
        return None

    @property
    def pending_challenges(self) -> Dict[str, HITLApprovalChallenge]:
        return {cid: c for cid, c in self._challenges.items() if c.status == "PENDING"}

    def record_decision(
        self,
        challenge_id: str,
        decision: str,
        decided_by: str = "human_operator",
        reasoning: str = "Decision recorded",
        hmac_signature: Optional[str] = None
    ) -> Any:
        dec_clean = "APPROVED" if decision.strip().upper() in ("APPROVE", "APPROVED") else decision.strip().upper()
        ch = self.get_challenge(challenge_id)
        if ch:
            if ch.decision is not None or ch.status in ("APPROVED", "REJECTED", "APPROVED_OVERRIDE", "RESOLVED") or getattr(ch, "consumed", False):
                raise ValueError("HITL challenge already finalized and cryptographically locked.")
            ch.status = dec_clean
            ch.decision = dec_clean
            ch.approver_id = decided_by
            ch.consumed = True
            self._sync_challenge_to_backend(ch)
        rec_data = {
            "challenge_id": challenge_id,
            "decision": dec_clean,
            "decided_by": decided_by,
            "reasoning": reasoning,
            "hmac_signature": hmac_signature,
            "timestamp": time.time(),
        }
        receipt = type("DecisionReceipt", (), rec_data)()
        self.decision_ledger[challenge_id] = receipt
        self._backend.set(f"hitl_decision:{challenge_id}", rec_data, ttl_seconds=86400.0)
        return receipt

    def should_trigger_hitl(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        tool_category: Optional[str] = None,
        jev_risk_score: float = 0.0,
        principal_role: str = "user"
    ) -> Tuple[bool, str]:
        """
        Evaluates whether a proposed action requires out-of-band human step-up approval:
        1. Destructive administrative operations (delete, drop, destroy, truncate, admin).
        2. Financial transfers exceeding financial_threshold.
        3. Grey-zone Jev semantic risk scores (uncertain risk between clean allow and instant block).
        """
        cat_lower = (tool_category or "").lower()
        tool_lower = tool_name.lower()

        # 1. Destructive admin operations
        destructive_keywords = ("delete", "drop", "destroy", "truncate", "revoke", "purge", "rmdir", "erase")
        if any(kw in tool_lower for kw in destructive_keywords) or cat_lower in ("admin", "destructive_db_admin", "destructive"):
            return True, "DESTRUCTIVE_ADMIN_OPERATION"

        # 2. Financial threshold check
        financial_keywords = ("financial", "pay", "wire", "transfer", "bonus", "payout", "disburse", "payroll", "settle", "settlement")
        is_financial = any(kw in tool_lower for kw in financial_keywords) or cat_lower in ("financial", "financial_write")
        if is_financial:
            amount = 0.0
            for k in ("amount", "total", "value", "transfer_amount", "salary", "bonus_amount"):
                if k in tool_args:
                    try:
                        raw_v = str(tool_args[k]).replace("$", "").replace(",", "").strip()
                        amount = float(raw_v)
                        break
                    except (ValueError, TypeError):
                        pass
            if amount >= self.financial_threshold:
                return True, f"FINANCIAL_THRESHOLD_EXCEEDED ({amount} >= {self.financial_threshold})"

        # 3. Grey-zone Jev risk score
        if self.grey_zone_min <= jev_risk_score <= self.grey_zone_max:
            return True, f"GREY_ZONE_JEV_RISK ({jev_risk_score:.3f} in [{self.grey_zone_min}, {self.grey_zone_max}])"

        return False, ""

    def create_challenge(
        self,
        trace_id: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        principal_id: str,
        ttl_seconds: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
        node_id: Optional[str] = None
    ) -> HITLApprovalChallenge:
        """
        Generates a tamper-proof HITLApprovalChallenge bound by HMAC-SHA256:
        HMAC_SHA256(secret, f"{trace_id}:{tool_name}:{canonical_args_json}:{principal_id}:{expires_at}")
        """
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        now = time.time()
        expires_at = now + ttl

        meta = dict(metadata or {})
        if node_id:
            meta["node_id"] = node_id

        canonical_args_json = json.dumps(tool_args, sort_keys=True, separators=(",", ":"))
        payload = f"{trace_id}:{tool_name}:{canonical_args_json}:{principal_id}:{expires_at}".encode("utf-8")
        challenge_hash = hmac.new(self.secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()

        challenge_id = f"hitl_{uuid.uuid4().hex[:16]}"
        challenge = HITLApprovalChallenge(
            challenge_id=challenge_id,
            trace_id=trace_id,
            tool_name=tool_name,
            tool_args=tool_args,
            canonical_args_json=canonical_args_json,
            principal_id=principal_id,
            created_at=now,
            expires_at=expires_at,
            challenge_hash=challenge_hash,
            status="PENDING",
            node_id=node_id,
            consumed=False,
            ttl_seconds=ttl,
            metadata=meta
        )
        self._challenges[challenge_id] = challenge
        self._sync_challenge_to_backend(challenge)
        logger.info(
            f"[HITL Gate] Created challenge '{challenge_id}' for trace '{trace_id}', tool '{tool_name}', node '{node_id}' (TTL: {ttl}s)."
        )
        return challenge

    def get_challenge(self, challenge_id: str) -> Optional[HITLApprovalChallenge]:
        raw = self._backend.get(f"hitl_challenge:{challenge_id}")
        ch = self._challenges.get(challenge_id)
        if isinstance(raw, dict):
            if ch is not None:
                # Sync terminal/consumed state from shared backend across pods
                if raw.get("consumed") and not ch.consumed:
                    ch.consumed = True
                    ch.status = str(raw.get("status", ch.status))
                    ch.decision = raw.get("decision", ch.decision)
                    ch.approver_id = raw.get("approver_id", ch.approver_id)
                return ch
            return self._hydrate_challenge_from_dict(raw)
        return ch

    def get_challenge_for_node(self, trace_id: str, node_id: str) -> Optional[HITLApprovalChallenge]:
        """Finds active or latest challenge for a specific (trace_id, node_id) pair."""
        for c in reversed(list(self._challenges.values())):
            if c.trace_id == trace_id:
                if (
                    c.node_id == node_id
                    or c.metadata.get("node_id") == node_id
                    or c.tool_name == node_id
                    or c.metadata.get("node_name") == node_id
                    or (isinstance(c.node_id, str) and (node_id in c.node_id or c.node_id in node_id))
                ):
                    return c
        return None

    def compute_decision_signature(self, challenge_hash: str, decision: str, approver_id: str) -> str:
        """
        Computes deterministic HMAC signature for a decision given the challenge hash.
        """
        payload = f"{challenge_hash}:{decision.upper()}:{approver_id}".encode("utf-8")
        return hmac.new(self.secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    def sign_decision(self, challenge_id: str, decision: str, approver_id: str) -> str:
        """
        Generates a cryptographic HMAC signature confirming the human decision.
        """
        challenge = self.get_challenge(challenge_id)
        if not challenge:
            raise ValueError(f"Challenge '{challenge_id}' not found.")
        return self.compute_decision_signature(challenge.challenge_hash, decision, approver_id)

    def reconstitute_challenge(
        self,
        challenge_id: str,
        trace_id: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        canonical_args_json: Optional[str] = None,
        principal_id: str = "system",
        created_at: Optional[float] = None,
        expires_at: Optional[float] = None,
        challenge_hash: Optional[str] = None,
        status: str = "PENDING",
        node_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 300
    ) -> HITLApprovalChallenge:
        """
        Reconstitutes a persisted challenge into in-process memory.
        Enables multi-worker and restart-safe challenge verification and decision signing.
        """
        c_time = created_at if created_at is not None else time.time()
        exp_time = expires_at if expires_at is not None else (c_time + ttl_seconds)
        canon = canonical_args_json or json.dumps(tool_args, sort_keys=True, separators=(",", ":"))
        if not challenge_hash:
            payload = f"{trace_id}:{tool_name}:{canon}:{principal_id}:{exp_time}".encode("utf-8")
            challenge_hash = hmac.new(self.secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()

        ch = HITLApprovalChallenge(
            challenge_id=challenge_id,
            trace_id=trace_id,
            tool_name=tool_name,
            tool_args=tool_args,
            canonical_args_json=canon,
            principal_id=principal_id,
            created_at=c_time,
            expires_at=exp_time,
            challenge_hash=challenge_hash,
            status=status,
            node_id=node_id,
            consumed=(status in ("APPROVED", "REJECTED", "EXPIRED", "TAMPERED")),
            ttl_seconds=ttl_seconds,
            metadata=metadata or {}
        )
        self._challenges[challenge_id] = ch
        self._sync_challenge_to_backend(ch)
        return ch

    def verify_and_consume_approval(
        self,
        challenge_id: str,
        approver_id: str,
        decision: str,
        signature: Optional[str] = None,
        current_tool_name: Optional[str] = None,
        current_args: Optional[Dict[str, Any]] = None,
        store: Optional[Any] = None
    ) -> Dict[str, Any]:
        """
        Verifies and consumes a cryptographic approval challenge.
        - If decision == 'APPROVED' and arguments match exact canonical hash -> allow execution.
        - If arguments differ (post-approval argument tampering) -> reject & trigger DAG saga rollback.
        - If decision == 'REJECTED' or expired -> trigger DAG saga rollback.
        - Single-use: once consumed, cannot be reused.
        """
        challenge = self.get_challenge(challenge_id)
        if not challenge:
            return {
                "success": False,
                "verdict": "CHALLENGE_NOT_FOUND",
                "reason": f"Approval challenge '{challenge_id}' not found.",
                "rollback": []
            }

        if challenge.consumed:
            return {
                "success": False,
                "verdict": "CHALLENGE_ALREADY_CONSUMED",
                "reason": f"Approval challenge '{challenge_id}' has already been consumed.",
                "rollback": []
            }

        # Check Expiration (TTL)
        if challenge.is_expired():
            challenge.status = "EXPIRED"
            challenge.consumed = True
            self._sync_challenge_to_backend(challenge)
            logger.warning(f"[HITL Gate] Challenge '{challenge_id}' expired. Initiating Saga Rollback.")
            rollback_plan = self._execute_rollback(challenge.trace_id, store)
            return {
                "success": False,
                "verdict": "CHALLENGE_EXPIRED",
                "reason": f"Approval challenge '{challenge_id}' expired (TTL exceeded).",
                "rollback": rollback_plan,
                "challenge_id": challenge_id
            }

        # Verify HMAC decision signature (required in production; never accept challenge_hash itself)
        is_prod = os.getenv("CAUSANT_ENV", "").strip().lower() in ("prod", "production")
        if is_prod and not signature:
            return {
                "success": False,
                "verdict": "INVALID_SIGNATURE",
                "reason": "Cryptographic HMAC approval signature is required in production mode.",
                "rollback": []
            }
        if signature:
            expected_sig = self.sign_decision(challenge_id, decision, approver_id)
            if not hmac.compare_digest(expected_sig, signature):
                return {
                    "success": False,
                    "verdict": "INVALID_SIGNATURE",
                    "reason": "Cryptographic signature validation failed.",
                    "rollback": []
                }

        dec_clean = decision.strip().upper()

        # Decision: REJECTED
        if dec_clean == "REJECTED":
            challenge.status = "REJECTED"
            challenge.decision = "REJECTED"
            challenge.approver_id = approver_id
            challenge.consumed = True
            self._sync_challenge_to_backend(challenge)
            rec_data = {
                "challenge_id": challenge_id,
                "decision": "REJECTED",
                "decided_by": approver_id,
                "reasoning": f"Action rejected by {approver_id}",
                "hmac_signature": signature,
                "timestamp": time.time(),
            }
            self.decision_ledger[challenge_id] = type("DecisionReceipt", (), rec_data)()
            self._backend.set(f"hitl_decision:{challenge_id}", rec_data, ttl_seconds=86400.0)
            logger.warning(
                f"[HITL Gate] Challenge '{challenge_id}' rejected by approver '{approver_id}'. "
                f"Triggering automated Saga Rollback for trace '{challenge.trace_id}'."
            )
            rollback_plan = self._execute_rollback(challenge.trace_id, store)
            return {
                "success": False,
                "verdict": "REJECTED",
                "reason": f"Action rejected by approver '{approver_id}'. Saga rollback executed.",
                "rollback": rollback_plan,
                "challenge_id": challenge_id
            }

        # Decision: APPROVED
        if dec_clean == "APPROVED":
            # 1. Post-Approval Argument Tampering Check on Tool Name
            if current_tool_name is not None and current_tool_name != challenge.tool_name:
                challenge.status = "TAMPERED"
                challenge.consumed = True
                self._sync_challenge_to_backend(challenge)
                logger.critical(
                    f"[HITL Gate Security Alert] Post-approval tool tampering detected! "
                    f"Approved tool: '{challenge.tool_name}', attempting: '{current_tool_name}'."
                )
                rollback_plan = self._execute_rollback(challenge.trace_id, store)
                return {
                    "success": False,
                    "verdict": "POST_APPROVAL_ARGUMENT_TAMPERING",
                    "reason": f"POST_APPROVAL_ARGUMENT_TAMPERING: Tool name mismatch: approved '{challenge.tool_name}' but attempted '{current_tool_name}'.",
                    "rollback": rollback_plan,
                    "challenge_id": challenge_id
                }

            # 2. Post-Approval Argument Tampering Check on Arguments
            if current_args is not None:
                current_canonical = json.dumps(current_args, sort_keys=True, separators=(",", ":"))
                if current_canonical != challenge.canonical_args_json:
                    challenge.status = "TAMPERED"
                    challenge.consumed = True
                    self._sync_challenge_to_backend(challenge)
                    logger.critical(
                        f"[HITL Gate Security Alert] Post-approval argument tampering detected! "
                        f"Canonical args mismatch for challenge '{challenge_id}'."
                    )
                    rollback_plan = self._execute_rollback(challenge.trace_id, store)
                    return {
                        "success": False,
                        "verdict": "POST_APPROVAL_ARGUMENT_TAMPERING",
                        "reason": "POST_APPROVAL_ARGUMENT_TAMPERING: Action arguments were modified after approval was granted.",
                        "rollback": rollback_plan,
                        "challenge_id": challenge_id
                    }

            # 3. Challenge Hash Integrity Check
            expected_hash = hmac.new(
                self.secret_key.encode("utf-8"),
                f"{challenge.trace_id}:{challenge.tool_name}:{challenge.canonical_args_json}:{challenge.principal_id}:{challenge.expires_at}".encode("utf-8"),
                hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected_hash, challenge.challenge_hash):
                challenge.status = "TAMPERED"
                challenge.consumed = True
                self._sync_challenge_to_backend(challenge)
                rollback_plan = self._execute_rollback(challenge.trace_id, store)
                return {
                    "success": False,
                    "verdict": "CHALLENGE_TAMPERED",
                    "reason": "Cryptographic challenge hash tampering detected.",
                    "rollback": rollback_plan,
                    "challenge_id": challenge_id
                }

            # Authorized & Verified
            challenge.status = "APPROVED"
            challenge.decision = "APPROVED"
            challenge.approver_id = approver_id
            challenge.consumed = True
            self._sync_challenge_to_backend(challenge)
            rec_data = {
                "challenge_id": challenge_id,
                "decision": "APPROVED",
                "decided_by": approver_id,
                "reasoning": f"Action approved by {approver_id}",
                "hmac_signature": signature,
                "timestamp": time.time(),
            }
            self.decision_ledger[challenge_id] = type("DecisionReceipt", (), rec_data)()
            self._backend.set(f"hitl_decision:{challenge_id}", rec_data, ttl_seconds=86400.0)
            logger.info(
                f"[HITL Gate] Challenge '{challenge_id}' successfully verified and consumed for trace '{challenge.trace_id}'."
            )
            return {
                "success": True,
                "verdict": "APPROVED",
                "challenge_id": challenge_id,
                "trace_id": challenge.trace_id,
                "tool_name": challenge.tool_name
            }

        return {
            "success": False,
            "verdict": "INVALID_DECISION",
            "reason": f"Unknown decision '{decision}'. Expected 'APPROVED' or 'REJECTED'.",
            "rollback": []
        }

    def _execute_rollback(self, trace_id: str, store: Optional[Any] = None) -> List[Dict[str, Any]]:
        """Invokes dcpg_store.execute_saga_rollback(trace_id) to revert all prior steps in DAG."""
        try:
            if store is not None and hasattr(store, "execute_saga_rollback"):
                return store.execute_saga_rollback(trace_id)
            if self.dcpg_store is not None and hasattr(self.dcpg_store, "execute_saga_rollback"):
                return self.dcpg_store.execute_saga_rollback(trace_id)
            from causant.state.dcpg_store import execute_saga_rollback
            return execute_saga_rollback(trace_id)
        except Exception as ex:
            logger.error(f"[HITL Gate] Error executing saga rollback for trace '{trace_id}': {ex}")
            return [{"error": str(ex)}]


_GLOBAL_HITL_GATE = CryptographicHITLGate()


def get_hitl_gate() -> CryptographicHITLGate:
    """Returns the global cryptographic HITL approval gate."""
    return _GLOBAL_HITL_GATE
