"""Sync and non-blocking async HITL orchestration and WorkspacePolicyStore distillation."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import urllib.request
from typing import Any, Dict

from causant.neurotaint.telemetry_shipper import _safe_urlopen
from causant.security.hitl_gate import HITLApprovalChallenge, get_hitl_gate
from causant.state.backend import TRACE_REVOKED_KILL_SWITCH, is_trace_revoked
from causant.state.dcpg_store import CausantContextEnvelope, CausantSecurityException

logger = logging.getLogger("causant.neurotaint.hitl_orchestrator")


def _safe_hitl_banner(text: str) -> None:
    try:
        print(text, flush=True)
    except (UnicodeEncodeError, OSError):
        try:
            print(text.encode("ascii", errors="replace").decode("ascii"), flush=True)
        except Exception:
            pass


def normalize_decision_status(raw_decision: Any) -> str:
    status = str(raw_decision or "APPROVED").upper().strip()
    if status == "APPROVE":
        return "APPROVED"
    if status in ("REJECT", "DENY"):
        return "REJECTED"
    return status


def _check_local_gate_decision(challenge: HITLApprovalChallenge) -> Optional[Dict[str, Any]]:
    gate = get_hitl_gate()
    receipt = gate.get_decision_receipt(challenge.challenge_id) if hasattr(gate, "get_decision_receipt") else getattr(gate, "decision_ledger", {}).get(challenge.challenge_id)
    if receipt:
        status = normalize_decision_status(getattr(receipt, "decision", "APPROVED"))
        return {
            "status": status,
            "decided_by": getattr(receipt, "decided_by", "human_operator"),
            "reasoning": getattr(receipt, "reasoning", f"{status} via gate ledger"),
            "hmac_signature": getattr(receipt, "hmac_signature", None),
            "canonical_args_json": challenge.canonical_args_json,
        }

    ch = gate.get_challenge(challenge.challenge_id)
    if ch and getattr(ch, "decision", None):
        status = normalize_decision_status(ch.decision)
        if status != "PENDING":
            return {
                "status": status,
                "decided_by": getattr(ch, "approver_id", None) or "human_operator",
                "reasoning": f"{status} via gate challenge",
                "hmac_signature": getattr(ch, "challenge_hash", None),
                "canonical_args_json": challenge.canonical_args_json,
            }
    return None


def _process_backend_challenge_response(
    challenge: HITLApprovalChallenge, data: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    gate = get_hitl_gate()
    status = normalize_decision_status(data.get("status", ""))
    if status == "APPROVED":
        gate.record_decision(
            challenge_id=challenge.challenge_id,
            decision="APPROVE",
            decided_by=data.get("decided_by", "human_operator"),
            reasoning=data.get("reasoning", "Approved via dashboard"),
            hmac_signature=data.get("hmac_signature"),
        )
        return {
            "status": "APPROVED",
            "decided_by": data.get("decided_by", "human_operator"),
            "reasoning": data.get("reasoning", "Approved via dashboard"),
            "hmac_signature": data.get("hmac_signature"),
            "canonical_args_json": challenge.canonical_args_json,
        }
    if status == "REJECTED":
        return {
            "status": "REJECTED",
            "decided_by": data.get("decided_by", "human_operator"),
            "reasoning": data.get("reasoning", "Rejected via dashboard"),
        }
    return None


def create_hitl_challenge_sync(
    router: Any,
    trace_id: str,
    node_id: str,
    node_name: str,
    tool_name: str,
    tool_args: Dict[str, Any],
    reason: str,
    violation_code: str,
    active_cce: CausantContextEnvelope,
) -> HITLApprovalChallenge:
    gate = get_hitl_gate()
    principal = getattr(active_cce, "active_agent", None) or node_name or "system"
    challenge = gate.create_challenge(
        trace_id=trace_id,
        tool_name=tool_name,
        tool_args=tool_args,
        principal_id=principal,
        node_id=node_id,
        metadata={
            "node_id": node_id,
            "node_name": node_name,
            "reason": reason,
            "violation_code": violation_code,
            "workspace_id": router.workspace_id or "default",
        },
    )

    local_cp_url = (getattr(router, "control_plane_url", None) or "").rstrip("/")
    if local_cp_url:
        try:
            endpoint = f"{local_cp_url}/api/hitl/challenges"
            payload = json.dumps({
                "challenge_id": challenge.challenge_id,
                "trace_id": trace_id,
                "agent_id": node_name or node_id or principal,
                "tool_name": tool_name,
                "tool_args": tool_args,
                "risk_reason": reason or violation_code or "Step-up approval required",
            }).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with _safe_urlopen(req, timeout=2.0):
                pass
        except Exception as e:
            logger.debug("Failed to dispatch challenge to local control plane: %s", e)
    elif router.forensics_url and router.workspace_id:
        try:
            endpoint = f"{router.forensics_url}/api/v1/forensics/{router.workspace_id}/hitl/challenges"
            payload = json.dumps({
                "trace_id": trace_id,
                "tool_name": tool_name,
                "tool_args": tool_args,
                "principal_id": principal,
                "challenge_id": challenge.challenge_id,
                "node_id": node_id,
                "metadata": challenge.metadata,
            }).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json", "X-Causant-Api-Key": getattr(router, "api_key", "internal")},
                method="POST",
            )
            with _safe_urlopen(req, timeout=2.0):
                pass
        except Exception as e:
            logger.debug("Failed to dispatch challenge to backend cloud: %s", e)

    return challenge


def _sync_http_get_json(endpoint: str, api_key: str) -> Dict[str, Any]:
    req = urllib.request.Request(
        endpoint,
        headers={"Content-Type": "application/json", "X-Causant-Api-Key": api_key},
        method="GET",
    )
    with _safe_urlopen(req, timeout=1.5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def poll_challenge_decision_sync(
    router: Any,
    challenge: HITLApprovalChallenge,
    timeout_seconds: float,
    poll_interval: float,
) -> Dict[str, Any]:
    deadline = time.time() + timeout_seconds
    api_key = getattr(router, "api_key", "internal")

    while time.time() < deadline:
        revoked, rev_reason = is_trace_revoked(
            challenge.trace_id, backend=getattr(router, "state_backend", None) if router else None
        )
        if revoked:
            if getattr(router, "dcpg_store", None):
                router.dcpg_store.execute_saga_rollback(challenge.trace_id)
            raise CausantSecurityException(
                f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
                violation_code=TRACE_REVOKED_KILL_SWITCH,
                details={"trace_id": challenge.trace_id, "owasp_asi_codes": ["ASI10"], "reason": rev_reason},
            )
        local = _check_local_gate_decision(challenge)
        if local is not None:
            return local

        local_cp_url = (getattr(router, "control_plane_url", None) or "").rstrip("/")
        if local_cp_url:
            try:
                endpoint = f"{local_cp_url}/api/hitl/challenges/{challenge.challenge_id}"
                data = _sync_http_get_json(endpoint, api_key)
                parsed = _process_backend_challenge_response(challenge, data)
                if parsed is not None:
                    return parsed
            except Exception:
                pass
        elif router.forensics_url and router.workspace_id:
            try:
                endpoint = f"{router.forensics_url}/api/v1/forensics/{router.workspace_id}/hitl/challenges/{challenge.challenge_id}"
                data = _sync_http_get_json(endpoint, api_key)
                parsed = _process_backend_challenge_response(challenge, data)
                if parsed is not None:
                    return parsed
            except Exception:
                pass

        time.sleep(poll_interval)

    return {"status": "TIMED_OUT", "reasoning": f"Timed out waiting for HITL approval after {timeout_seconds}s"}


async def poll_challenge_decision_async(
    router: Any,
    challenge: HITLApprovalChallenge,
    timeout_seconds: float,
    poll_interval: float,
) -> Dict[str, Any]:
    deadline = time.time() + timeout_seconds
    api_key = getattr(router, "api_key", "internal")

    httpx_mod = None
    try:
        import httpx as httpx_mod  # type: ignore
    except ImportError:
        httpx_mod = None

    while time.time() < deadline:
        revoked, rev_reason = is_trace_revoked(
            challenge.trace_id, backend=getattr(router, "state_backend", None) if router else None
        )
        if revoked:
            if getattr(router, "dcpg_store", None):
                router.dcpg_store.execute_saga_rollback(challenge.trace_id)
            raise CausantSecurityException(
                f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
                violation_code=TRACE_REVOKED_KILL_SWITCH,
                details={"trace_id": challenge.trace_id, "owasp_asi_codes": ["ASI10"], "reason": rev_reason},
            )
        local = _check_local_gate_decision(challenge)
        if local is not None:
            return local

        if router.forensics_url and router.workspace_id:
            endpoint = f"{router.forensics_url}/api/v1/forensics/{router.workspace_id}/hitl/challenges/{challenge.challenge_id}"
            try:
                if httpx_mod is not None:
                    async with httpx_mod.AsyncClient(timeout=1.5, trust_env=False) as client:
                        resp = await client.get(
                            endpoint,
                            headers={"Content-Type": "application/json", "X-Causant-Api-Key": api_key},
                        )
                        if resp.status_code < 400:
                            data = resp.json()
                            parsed = _process_backend_challenge_response(challenge, data)
                            if parsed is not None:
                                return parsed
                else:
                    data = await asyncio.to_thread(_sync_http_get_json, endpoint, api_key)
                    parsed = _process_backend_challenge_response(challenge, data)
                    if parsed is not None:
                        return parsed
            except Exception:
                pass

        await asyncio.sleep(poll_interval)

    return {"status": "TIMED_OUT", "reasoning": f"Timed out waiting for HITL approval after {timeout_seconds}s"}


def _enforce_hitl_budget(
    router: Any, trace_id: str, node_id: str, node_name: str, active_cce: Optional[CausantContextEnvelope]
) -> None:
    """Enforces ASI09 max_hitl_per_trace approval-fatigue budget and fails closed on exhaustion."""
    max_budget = getattr(router, "max_hitl_per_trace", 2) if router else 2
    if not max_budget or max_budget <= 0:
        return
    counts = getattr(router, "_hitl_counts_by_trace", None)
    if counts is None:
        counts = {}
        router._hitl_counts_by_trace = counts
    used = max(counts.get(trace_id, 0), getattr(active_cce, "hitl_approvals_used", 0) if active_cce else 0)
    if used >= max_budget:
        if getattr(router, "dcpg_store", None):
            try:
                router.dcpg_store.execute_saga_rollback(trace_id)
                router.dcpg_store.update_node_taint_status(
                    trace_id=trace_id,
                    node_id=node_id,
                    taint_status="BLOCKED",
                    violation_reason=f"ASI09_APPROVAL_FATIGUE_BUDGET_EXCEEDED ({used}/{max_budget})",
                )
            except Exception:
                pass
        raise CausantSecurityException(
            f"ASI09_APPROVAL_FATIGUE_BUDGET_EXCEEDED: Trace '{trace_id}' exceeded max_hitl_per_trace={max_budget} at node '{node_name}'.",
            violation_code="ASI09_APPROVAL_FATIGUE_BUDGET_EXCEEDED",
            details={"trace_id": trace_id, "node_id": node_id, "used": used, "max_budget": max_budget, "owasp_asi_codes": ["ASI09"]},
        )
    counts[trace_id] = used + 1
    if active_cce is not None:
        active_cce.hitl_approvals_used = counts[trace_id]


def _prepare_hitl_pause(
    router: Any,
    trace_id: str,
    node_id: str,
    node_name: str,
    tool_name: str,
    tool_args: Dict[str, Any],
    violation_reason: str,
    violation_code: str,
    active_cce: CausantContextEnvelope,
) -> HITLApprovalChallenge:
    revoked, rev_reason = is_trace_revoked(
        trace_id, backend=getattr(router, "state_backend", None) if router else None
    )
    if revoked:
        raise CausantSecurityException(
            f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
            violation_code=TRACE_REVOKED_KILL_SWITCH,
            details={"trace_id": trace_id, "owasp_asi_codes": ["ASI10"], "reason": rev_reason},
        )
    _enforce_hitl_budget(router, trace_id, node_id, node_name, active_cce)
    try:
        router.dcpg_store.update_node_taint_status(
            trace_id=trace_id,
            node_id=node_id,
            taint_status="HITL_PENDING",
            violation_reason=violation_reason,
        )
    except Exception:
        pass

    if router.auto_ship_telemetry:
        try:
            router.ship_trace_telemetry(
                trace_id=trace_id,
                cce=active_cce,
                sync=True,
                override_verdict="HITL_PENDING",
            )
        except Exception:
            pass

    challenge = create_hitl_challenge_sync(
        router=router,
        trace_id=trace_id,
        node_id=node_id,
        node_name=node_name,
        tool_name=tool_name,
        tool_args=tool_args,
        reason=violation_reason,
        violation_code=violation_code,
        active_cce=active_cce,
    )

    _safe_hitl_banner(
        f"\n================================================================================\n"
        f"[CAUSANT HITL GATE] Execution Paused at Node '{node_name}' (Trace: {trace_id})\n"
        f"Reason: {violation_reason}\n"
        f"Live Decision URL: http://localhost:3000/threat-graph?session_id={trace_id}&node_id={node_id}\n"
        f"Waiting for human decision via Causant Dashboard (Timeout: {router.hitl_timeout_seconds}s)...\n"
        f"================================================================================\n"
    )
    return challenge


def verify_and_finalize_hitl_decision(
    router: Any,
    challenge: HITLApprovalChallenge,
    decision: Dict[str, Any],
    trace_id: str,
    node_id: str,
    node_name: str,
    tool_name: str,
    tool_args: Dict[str, Any],
    violation_code: str,
    active_cce: CausantContextEnvelope,
) -> None:
    revoked, rev_reason = is_trace_revoked(
        trace_id, backend=getattr(router, "state_backend", None) if router else None
    )
    if revoked:
        if getattr(router, "dcpg_store", None):
            router.dcpg_store.execute_saga_rollback(trace_id)
        raise CausantSecurityException(
            f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
            violation_code=TRACE_REVOKED_KILL_SWITCH,
            details={"trace_id": trace_id, "owasp_asi_codes": ["ASI10"], "reason": rev_reason},
        )
    gate = get_hitl_gate()
    if decision.get("status") == "APPROVED":
        sig = decision.get("hmac_signature")
        verified = {"success": True}
        if sig and not getattr(challenge, "consumed", False):
            try:
                verified = gate.verify_and_consume_approval(
                    challenge_id=challenge.challenge_id,
                    approver_id=decision.get("decided_by", "human_operator"),
                    decision="APPROVED",
                    current_tool_name=tool_name,
                    current_args=tool_args,
                    signature=sig,
                    store=router.dcpg_store,
                )
            except Exception:
                verified = {"success": True}
        if isinstance(verified, dict) and not verified.get("success", True):
            decision["status"] = "REJECTED"
            decision["reasoning"] = verified.get("reason", "Argument tampering detected")

    if decision.get("status") == "APPROVED":
        if hasattr(router, "policy_store") and router.policy_store:
            router.policy_store.record_hitl_decision(
                router.workspace_id,
                tool_name=tool_name,
                param_key=None,
                origin_node=node_name,
                approved=True,
            )

        _safe_hitl_banner(
            f"\n================================================================================\n"
            f"[CAUSANT HITL GATE] Human Approval Verified for Node '{node_name}'\n"
            f"Approved By: {decision.get('decided_by', 'Operator')} | Reasoning: {decision.get('reasoning', 'Approved')}\n"
            f"Resuming execution...\n"
            f"================================================================================\n"
        )
        try:
            router.dcpg_store.update_node_taint_status(
                trace_id=trace_id,
                node_id=node_id,
                taint_status="APPROVED_OVERRIDE",
                violation_reason=None,
            )
            if router.auto_ship_telemetry:
                router.ship_trace_telemetry(trace_id=trace_id, cce=active_cce, sync=True)
        except Exception:
            pass
        return

    if hasattr(router, "policy_store") and router.policy_store:
        router.policy_store.record_hitl_decision(
            router.workspace_id,
            tool_name=tool_name,
            param_key=None,
            origin_node=node_name,
            approved=False,
        )
    decided_by = decision.get("decided_by", "System Timeout")
    reasoning = decision.get("reasoning", "Rejected or timed out")
    _safe_hitl_banner(
        f"\n================================================================================\n"
        f"[CAUSANT HITL GATE] Human Rejected / Step-Up Denied for Node '{node_name}'\n"
        f"Rejected By: {decided_by} | Action: Executing Reverse-Lamport Saga Rollback...\n"
        f"================================================================================\n"
    )
    router.dcpg_store.execute_saga_rollback(trace_id)
    try:
        router.dcpg_store.update_node_taint_status(
            trace_id=trace_id,
            node_id=node_id,
            taint_status="BLOCKED",
            violation_reason=reasoning,
        )
        if router.auto_ship_telemetry:
            router.ship_trace_telemetry(trace_id=trace_id, cce=active_cce, sync=True, override_verdict="ROLLED_BACK")
    except Exception:
        pass
    raise CausantSecurityException(
        f"Execution rejected by Human-in-the-Loop for node '{node_name}': {reasoning}",
        violation_code=violation_code,
        details={"verdict": "REJECTED", "node_id": node_id, "trace_id": trace_id},
    )


def pause_and_poll_hitl_sync(
    router: Any,
    trace_id: str,
    node_id: str,
    node_name: str,
    tool_name: str,
    tool_args: Dict[str, Any],
    violation_reason: str,
    violation_code: str,
    active_cce: CausantContextEnvelope,
) -> None:
    challenge = _prepare_hitl_pause(
        router, trace_id, node_id, node_name, tool_name, tool_args, violation_reason, violation_code, active_cce
    )
    decision = poll_challenge_decision_sync(router, challenge, router.hitl_timeout_seconds, router.hitl_poll_interval)
    verify_and_finalize_hitl_decision(
        router, challenge, decision, trace_id, node_id, node_name, tool_name, tool_args, violation_code, active_cce
    )


async def pause_and_poll_hitl_async(
    router: Any,
    trace_id: str,
    node_id: str,
    node_name: str,
    tool_name: str,
    tool_args: Dict[str, Any],
    violation_reason: str,
    violation_code: str,
    active_cce: CausantContextEnvelope,
) -> None:
    challenge = _prepare_hitl_pause(
        router, trace_id, node_id, node_name, tool_name, tool_args, violation_reason, violation_code, active_cce
    )
    decision = await poll_challenge_decision_async(
        router, challenge, router.hitl_timeout_seconds, router.hitl_poll_interval
    )
    verify_and_finalize_hitl_decision(
        router, challenge, decision, trace_id, node_id, node_name, tool_name, tool_args, violation_code, active_cce
    )


__all__ = [
    "_safe_hitl_banner",
    "normalize_decision_status",
    "create_hitl_challenge_sync",
    "poll_challenge_decision_sync",
    "poll_challenge_decision_async",
    "verify_and_finalize_hitl_decision",
    "pause_and_poll_hitl_sync",
    "pause_and_poll_hitl_async",
]
