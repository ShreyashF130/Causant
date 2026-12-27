"""
Systemic Multi-Agent Circuit Breakers, Re-Grounding Gate & Saga Compensation Ledger
(OWASP ASI08 / ASI10).

- `CascadeCircuitBreaker`: StateBackend-backed cumulative spend cap (stops salami
  split-transaction attacks), cross-agent handoff velocity cap, and zero-state-change
  ping-pong feedback-loop detector.
- `ReGroundingGate`: verifies critical integrity fields (`amount`, `recipient`,
  `iban`, `target_id`) on high-stakes mutating sinks at delegation depth >= 2
  against Step-0 user intent or verified system-of-record reads.
- `SagaCompensationLedger`: registers compensating undo actions per `trace_id`
  and executes rollbacks in strict LIFO reverse order with redacted OTel/ACS audit logs.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from causant.server.event_client import emit_control_plane_event
from causant.state.backend import StateBackend, resolve_store_backend
from causant.telemetry.acs_otel import emit_acs_otel_span

CASCADE_CIRCUIT_BREAKER_TRIPPED = "CASCADE_CIRCUIT_BREAKER_TRIPPED"
UNGROUNDED_MULTI_HOP_MUTATION = "UNGROUNDED_MULTI_HOP_MUTATION"


def _is_backend_error(exc: Exception) -> bool:
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    name = type(exc).__name__.lower()
    mod = type(exc).__module__.lower()
    return "redis" in mod or any(t in name for t in ("redis", "connection", "timeout", "busy", "network"))


class CascadeCircuitBreaker:
    """StateBackend-backed per-trace systemic circuit breaker (multi-pod safe)."""

    def __init__(
        self,
        *,
        max_cumulative_amount: float = 0.0,
        max_handoffs_per_trace: int = 0,
        max_loop_repeats: int = 0,
        ttl_seconds: float = 3600.0,
        backend: Optional[StateBackend] = None,
    ):
        self.max_cumulative_amount = float(max_cumulative_amount)
        self.max_handoffs_per_trace = int(max_handoffs_per_trace)
        self.max_loop_repeats = int(max_loop_repeats)
        self.ttl_seconds = float(ttl_seconds)
        self._lock = threading.RLock()
        self._backend = resolve_store_backend(backend)

    def check_and_record_spend(
        self,
        trace_id: str,
        amount: float,
        max_cumulative_amount: Optional[float] = None,
    ) -> Tuple[bool, Optional[str], Dict[str, Any]]:
        cap = self.max_cumulative_amount if max_cumulative_amount is None else float(max_cumulative_amount)
        if cap <= 0.0 or amount <= 0.0:
            return True, None, {"cumulative_amount": 0.0, "cap": cap}
        amount_cents = int(round(float(amount) * 100))
        limit_cents = int(round(float(cap) * 100))
        key = f"cascade_spend:{trace_id}"
        try:
            allowed, total_cents = self._backend.consume_spend_cap(
                key, amount_cents, limit_cents, ttl_seconds=self.ttl_seconds
            )
            if not allowed:
                emit_control_plane_event({
                    "trace_id": trace_id,
                    "agent_id": "cascade_breaker",
                    "tool_name": "cumulative_spend",
                    "category": "CASCADE_BREAKER",
                    "disposition": "DENY",
                    "violation_code": "SALAMI_SPEND_CAP_EXCEEDED",
                    "asi_codes": ["ASI08"],
                    "reason": f"Cumulative spend cap exceeded ({round(total_cents/100.0,2)}/{round(limit_cents/100.0,2)})",
                })
                return (
                    False,
                    CASCADE_CIRCUIT_BREAKER_TRIPPED,
                    {
                        "breaker": "cumulative_spend",
                        "current": round(total_cents / 100.0, 2),
                        "attempted": round(amount_cents / 100.0, 2),
                        "projected": round((total_cents + amount_cents) / 100.0, 2),
                        "cap": round(limit_cents / 100.0, 2),
                    },
                )
            return True, None, {"cumulative_amount": round(total_cents / 100.0, 2), "cap": round(limit_cents / 100.0, 2)}
        except Exception as exc:
            if _is_backend_error(exc):
                return False, "STATE_BACKEND_UNAVAILABLE", {"breaker": "cumulative_spend", "fail_closed": True, "error": str(exc)}
            raise

    def check_and_record_handoff(
        self,
        trace_id: str,
        max_handoffs: Optional[int] = None,
    ) -> Tuple[bool, Optional[str], Dict[str, Any]]:
        cap = self.max_handoffs_per_trace if max_handoffs is None else int(max_handoffs)
        if cap <= 0:
            return True, None, {"handoffs": 0, "cap": cap}
        key = f"cascade_handoffs:{trace_id}"
        try:
            allowed, new_count = self._backend.consume_counter_cap(key, cap, ttl_seconds=self.ttl_seconds)
            if not allowed:
                emit_control_plane_event({
                    "trace_id": trace_id,
                    "agent_id": "cascade_breaker",
                    "tool_name": "handoff_velocity",
                    "category": "CASCADE_BREAKER",
                    "disposition": "DENY",
                    "violation_code": CASCADE_CIRCUIT_BREAKER_TRIPPED,
                    "asi_codes": ["ASI08"],
                    "reason": f"Handoff velocity cap exceeded ({new_count}/{cap})",
                })
                return (
                    False,
                    CASCADE_CIRCUIT_BREAKER_TRIPPED,
                    {"breaker": "handoff_velocity", "handoffs": new_count, "cap": cap},
                )
            return True, None, {"handoffs": new_count, "cap": cap}
        except Exception as exc:
            if _is_backend_error(exc):
                return False, "STATE_BACKEND_UNAVAILABLE", {"breaker": "handoff_velocity", "fail_closed": True, "error": str(exc)}
            raise

    def check_and_record_loop(
        self,
        trace_id: str,
        tool_name: str,
        args: Dict[str, Any],
        max_repeats: Optional[int] = None,
    ) -> Tuple[bool, Optional[str], Dict[str, Any]]:
        cap = self.max_loop_repeats if max_repeats is None else int(max_repeats)
        if cap <= 0:
            return True, None, {"repeats": 0, "cap": cap}
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":"), default=str)
        sig = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
        key = f"cascade_loop:{trace_id}:{sig}"
        try:
            allowed, new_count = self._backend.consume_counter_cap(key, cap, ttl_seconds=self.ttl_seconds)
            if not allowed:
                emit_control_plane_event({
                    "trace_id": trace_id,
                    "agent_id": "cascade_breaker",
                    "tool_name": tool_name,
                    "category": "CASCADE_BREAKER",
                    "disposition": "DENY",
                    "violation_code": CASCADE_CIRCUIT_BREAKER_TRIPPED,
                    "asi_codes": ["ASI08"],
                    "reason": f"Feedback loop detected on '{tool_name}' ({new_count}/{cap})",
                })
                return (
                    False,
                    CASCADE_CIRCUIT_BREAKER_TRIPPED,
                    {"breaker": "feedback_loop", "tool_name": tool_name, "repeats": new_count, "cap": cap},
                )
            return True, None, {"repeats": new_count, "cap": cap}
        except Exception as exc:
            if _is_backend_error(exc):
                return False, "STATE_BACKEND_UNAVAILABLE", {"breaker": "feedback_loop", "fail_closed": True, "error": str(exc)}
            raise


_MONETARY_FIELDS: Set[str] = {
    "amount", "total", "price", "value", "balance", "fee", "cost", "salary",
}
_CURRENCY_STRIP_RE = re.compile(r"(?:\b(?:USD|EUR|GBP|INR|CHF|JPY|CAD|AUD)\b|[$€£₹¥,\s])", re.IGNORECASE)


def _parse_canonical_decimal(val: Any) -> Optional[Decimal]:
    """Parses numeric or currency-formatted strings into an exact canonical Decimal."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, Decimal):
        return val
    if isinstance(val, (int, float)):
        try:
            return Decimal(str(val))
        except InvalidOperation:
            return None
    if isinstance(val, str):
        cleaned = _CURRENCY_STRIP_RE.sub("", val.strip())
        if not cleaned:
            return None
        try:
            return Decimal(cleaned)
        except InvalidOperation:
            return None
    return None


class ReGroundingGate:
    """
    Prevents multi-hop summary drift on high-stakes mutating sinks (`FINANCIAL`,
    `DELETE`, `ADMIN`) when delegation depth >= 2.
    """

    CRITICAL_FIELDS: Tuple[str, ...] = ("amount", "recipient", "iban", "target_id")
    HIGH_STAKES_CATEGORIES: Set[str] = {"FINANCIAL", "DELETE", "ADMIN"}

    @classmethod
    def check(
        cls,
        *,
        tool_category: str,
        delegation_depth: int,
        action_args: Dict[str, Any],
        grounded_values: Dict[str, Iterable[Any]],
        fail_mode: str = "DENY",
    ) -> Tuple[bool, Optional[str], str, Dict[str, Any]]:
        """
        Returns `(is_grounded, violation_code, reason, details)`.
        """
        if str(tool_category or "").upper() not in cls.HIGH_STAKES_CATEGORIES or int(delegation_depth) < 2:
            return True, None, "RE_GROUNDING_NOT_REQUIRED", {}

        drifted: List[Dict[str, Any]] = []
        for field_name in cls.CRITICAL_FIELDS:
            if field_name not in action_args or action_args[field_name] is None:
                continue
            allowed_vals = grounded_values.get(field_name)
            if not allowed_vals:
                continue
            actual = action_args[field_name]
            if field_name.lower() in _MONETARY_FIELDS:
                actual_dec = _parse_canonical_decimal(actual)
                if actual_dec is not None:
                    grounded_decs = [d for gv in allowed_vals if (d := _parse_canonical_decimal(gv)) is not None]
                    if grounded_decs and any(actual_dec == gd for gd in grounded_decs):
                        continue
                    drifted.append({
                        "field": field_name,
                        "proposed": actual,
                        "grounded": [str(gd) for gd in grounded_decs] or [str(gv) for gv in allowed_vals],
                    })
                    continue
            norm_actual = str(actual).strip().lower()
            norm_allowed: Set[str] = set()
            for gv in allowed_vals:
                norm_allowed.add(str(gv).strip().lower())
                if isinstance(gv, (int, float)):
                    norm_allowed.add(str(float(gv)))
                    if float(gv).is_integer():
                        norm_allowed.add(str(int(float(gv))))
            if isinstance(actual, (int, float)):
                if str(float(actual)) in norm_allowed or (float(actual).is_integer() and str(int(float(actual))) in norm_allowed):
                    continue
            if norm_actual not in norm_allowed:
                drifted.append({
                    "field": field_name,
                    "proposed": actual,
                    "grounded": sorted(norm_allowed),
                })

        if drifted:
            v_code = UNGROUNDED_MULTI_HOP_MUTATION
            reason = (
                f"{v_code}: High-stakes {tool_category} action at delegation depth {delegation_depth} "
                f"drifted from grounded source-of-record values: {drifted}"
            )
            emit_control_plane_event({
                "agent_id": "regrounding_gate",
                "tool_name": str(tool_category),
                "category": "REGROUNDING",
                "disposition": "DENY",
                "violation_code": v_code,
                "asi_codes": ["ASI08"],
                "reason": reason,
            })
            return False, v_code, reason, {"drifted": drifted, "fail_mode": fail_mode, "owasp_asi_codes": ["ASI08"]}
        return True, None, "GROUNDED", {}


class SagaCompensationLedger:
    """
    SagaLLM transactional compensation ledger per `trace_id`.
    Executes registered undo actions in strict LIFO reverse order on rollback
    and records redacted audit outcomes into OTel/ACS telemetry.
    """

    def __init__(self, backend: Optional[StateBackend] = None):
        self._lock = threading.RLock()
        self._backend = resolve_store_backend(backend)
        self._callbacks: Dict[str, List[Dict[str, Any]]] = {}

    def register_step(
        self,
        trace_id: str,
        step_id: str,
        tool_name: str,
        *,
        undo_fn: Optional[Callable[[Dict[str, Any]], Any]] = None,
        args: Optional[Dict[str, Any]] = None,
        descriptor: Optional[str] = None,
    ) -> None:
        entry_meta = {
            "step_id": str(step_id),
            "tool_name": str(tool_name),
            "descriptor": descriptor or f"undo:{tool_name}:{step_id}",
            "args": dict(args or {}),
            "registered_at": time.time(),
            "status": "PENDING",
        }
        with self._lock:
            self._callbacks.setdefault(trace_id, []).append({**entry_meta, "undo_fn": undo_fn})
            existing = self._backend.get(f"saga_steps:{trace_id}")
            steps: List[Dict[str, Any]] = list(existing) if isinstance(existing, list) else []
            steps.append(entry_meta)
            self._backend.set(f"saga_steps:{trace_id}", steps, ttl_seconds=86400.0)

    def rollback_trace(self, trace_id: str, reason: str = "Security rollback") -> Dict[str, Any]:
        with self._lock:
            entries = list(self._callbacks.get(trace_id, []))
        # Strict LIFO reverse order
        results: List[Dict[str, Any]] = []
        for item in reversed(entries):
            fn = item.get("undo_fn")
            status = "NO_CALLBACK"
            err_msg = None
            if callable(fn):
                try:
                    fn(dict(item.get("args") or {}))
                    status = "COMPENSATED"
                except Exception as exc:
                    status = "FAILED"
                    err_msg = str(exc)
            results.append({
                "step_id": item["step_id"],
                "tool_name": item["tool_name"],
                "descriptor": item["descriptor"],
                "status": status,
                "error": err_msg,
            })

        summary = {
            "trace_id": trace_id,
            "reason": reason,
            "compensated_count": sum(1 for r in results if r["status"] == "COMPENSATED"),
            "steps": results,
            "rolled_back_at": time.time(),
        }
        try:
            self._backend.set(f"saga_rollback:{trace_id}", summary, ttl_seconds=86400.0)
        except Exception:
            pass
        try:
            emit_acs_otel_span(
                "DENY",
                operation_name="causant.saga.rollback",
                trace_id=trace_id,
                extra_attributes={
                    "causant.saga.reason": reason,
                    "causant.saga.compensated_count": summary["compensated_count"],
                    "causant.owasp.asi_codes": ["ASI08", "ASI10"],
                },
            )
        except Exception:
            pass
        return summary


__all__ = [
    "CASCADE_CIRCUIT_BREAKER_TRIPPED",
    "UNGROUNDED_MULTI_HOP_MUTATION",
    "CascadeCircuitBreaker",
    "ReGroundingGate",
    "SagaCompensationLedger",
]
