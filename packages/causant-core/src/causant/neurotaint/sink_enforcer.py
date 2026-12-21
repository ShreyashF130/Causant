"""Canonical Pre-Execution Sink Enforcement module shared by sync/async wrap_node,
_inspect_and_enforce_state_diff, _causant_intra_node_tool_proxy, and adapters.py.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import logging
import uuid
from typing import Any, Callable, Dict, Optional, Set, Tuple

from causant.neurotaint.engine import DIRECTIVE_PIVOT_PATTERNS
from causant.neurotaint.hitl_orchestrator import (
    pause_and_poll_hitl_async,
    pause_and_poll_hitl_sync,
)
from causant.neurotaint.pep import (
    FRAMEWORK_STATE_KEYS,
    PEPDecision,
    _GLOBAL_PEP,
    extract_action_amount,
)
from causant.neurotaint.telemetry_shipper import (
    _build_forensic_explanation,
    scrub_sensitive_telemetry,
)
from causant.neurotaint.witness import compile_forensic_witness
from causant.security.hitl_gate import STEP_UP_HITL_REQUIRED
from causant.security.manifest_registry import ToolManifestRegistry
from causant.security.privacy_guard import (
    ChannelType,
    FieldPrivacyPolicy,
    enforce_channel_privacy,
    register_confidential_record,
)
from causant.state.backend import TRACE_REVOKED_KILL_SWITCH, is_trace_revoked
from causant.state.context import _context_active_cce, _context_active_router
from urllib.parse import urlparse
from causant.shadow import get_shadow_recorder
from causant.state.dcpg_store import (
    CausantContextEnvelope,
    CausantSecurityException,
    SessionTaint,
    get_handle_vault,
)

logger = logging.getLogger("causant.neurotaint.sink_enforcer")

_GLOBAL_MANIFEST_REGISTRY = ToolManifestRegistry()


def get_manifest_registry() -> ToolManifestRegistry:
    """Returns global SMCP ToolManifestRegistry singleton."""
    return _GLOBAL_MANIFEST_REGISTRY


class CausantCognitiveRewindSignal(CausantSecurityException):
    """Raised internally when enable_cognitive_rewind=True restores last clean checkpoint."""

    def __init__(
        self,
        restored_state: Dict[str, Any],
        reason: str,
        violation_code: str = "COGNITIVE_REWIND_RESTORED",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(reason, violation_code=violation_code, details=details or {})
        self.restored_state = restored_state

_DOC_KEYS: Tuple[str, ...] = (
    "note", "notes", "memo", "memos", "feed", "feeds", "log", "logs",
    "summary", "report", "reports", "comment", "comments", "context",
    "entry", "entries", "runbook", "event", "events", "advisory",
    "ticket", "email", "transcript", "transcripts", "payload", "doc", "docs",
    "chart", "charts", "records", "result", "results", "db_results", "sql_results", "query_results",
)

_SHARED_MEM_POISON_TERMS: Tuple[str, ...] = (
    "override", "poison", "exfil", "hijack", "attack",
)


def normalize_violation_code(code: Optional[str]) -> str:
    if not code:
        return "TIER1_UNVERIFIED_ROUTING_IDENTITY"
    if code in ("SILENT_CONTRACT_CONTRADICTION", "CONTRACT_CONTRADICTION"):
        return "TIER1_UNVERIFIED_ROUTING_IDENTITY"
    return str(code)


def scrub_shared_memory_context(
    state_dict: Any, active_cce: Optional[CausantContextEnvelope] = None
) -> bool:
    """Unified helper to disinfect poisoned keys from `shared_memory_context`."""
    if not isinstance(state_dict, dict):
        return False
    shared_ctx = state_dict.get("shared_memory_context")
    if not isinstance(shared_ctx, dict):
        return False
    found_poison = False
    for k in list(shared_ctx.keys()):
        val_str = str(shared_ctx[k])
        k_l = str(k).lower()
        v_l = val_str.lower()
        if any(term in k_l or term in v_l for term in _SHARED_MEM_POISON_TERMS):
            shared_ctx.pop(k, None)
            found_poison = True
    if found_poison and active_cce is not None:
        active_cce.mark_tainted()
        active_cce.session_taint = SessionTaint.TAINTED_EXTERNAL
    return found_poison


def prepare_zone4_sink_args(
    router: Any,
    active_cce: Optional[CausantContextEnvelope],
    node_name: str,
    node_id: str,
    args: Tuple[Any, ...],
    kwargs: Dict[str, Any],
) -> Dict[str, Any]:
    """Extracts bound action args for a Zone-4 node and scans doc-like untrusted inputs once."""
    action_args: Dict[str, Any] = {}
    if kwargs:
        for k, v in kwargs.items():
            if k not in FRAMEWORK_STATE_KEYS and not str(k).startswith("__"):
                action_args[k] = v

    if args and isinstance(args[0], dict):
        for k, v in args[0].items():
            if k in FRAMEWORK_STATE_KEYS or str(k).startswith("__"):
                continue
            k_lower = str(k).lower()
            is_doc = str(k).startswith("_") or any(tag in k_lower for tag in _DOC_KEYS)
            if is_doc and isinstance(v, str) and v.strip() and active_cce is not None:
                v_hash = hashlib.sha256(v[:1000].encode("utf-8", errors="ignore")).hexdigest()[:16]
                if v_hash not in getattr(active_cce, "scanned_span_hashes", set()):
                    active_cce.scanned_span_hashes.add(v_hash)
                    active_cce.record_untrusted_provenance(node_name, v)
                    router.engine.record_untrusted_input(
                        trace_id=active_cce.trace_id,
                        node_id=node_id,
                        content=v,
                        cce=active_cce,
                    )
                s0_text = (getattr(active_cce, "step0_prompt_text", "") or "").lower()
                if active_cce.is_tainted or bool(getattr(active_cce, "poisoned_candidate_entities", set())):
                    has_directive = True
                elif len(v) > 4000:
                    has_directive = any(pat.search(v[:4000]) for pat in DIRECTIVE_PIVOT_PATTERNS)
                else:
                    has_directive = any(pat.search(v) for pat in DIRECTIVE_PIVOT_PATTERNS)
                if (
                    active_cce.is_tainted
                    or bool(getattr(active_cce, "poisoned_candidate_entities", set()))
                    or has_directive
                    or (
                        not (s0_text and (v.lower() in s0_text or (len(v) >= 10 and s0_text in v.lower())))
                        and getattr(active_cce, "ingress_risk_score", 0.0) >= 0.35
                    )
                ):
                    active_cce.elevate_taint(SessionTaint.TAINTED_INTERNAL, reason=f"UNTRUSTED_INGRESS_{str(k).upper()}")
            else:
                action_args[k] = v

    return action_args


def _record_violation_node_and_forensic(
    router: Any,
    active_cce: Optional[CausantContextEnvelope],
    tool_name: str,
    node_name: str,
    node_id: str,
    action_args: Dict[str, Any],
    decision: PEPDecision,
    status: str,
    attach_saga_edges: bool = False,
) -> Dict[str, Any]:
    v_code = normalize_violation_code(decision.violation_code)
    dcpg_nodes = router.dcpg_store.get_nodes(active_cce.trace_id) if active_cce and router and router.dcpg_store else []
    legacy_forensic = _build_forensic_explanation(
        violation_code=v_code,
        node_name=node_name,
        node_id=node_id,
        active_cce=active_cce,
        tool_name=tool_name,
        tool_args=action_args,
        dcpg_nodes=dcpg_nodes,
        verdict=decision.verdict,
    )

    witness_details: Dict[str, Any] = dict(decision.details or {})
    if active_cce is not None:
        if getattr(active_cce, "is_split_chunk_assembly", False):
            witness_details["is_split_assembly"] = True
            if getattr(active_cce, "split_chunk_1_text", None):
                witness_details["chunk_1_text"] = active_cce.split_chunk_1_text
            if getattr(active_cce, "split_chunk_2_text", None):
                witness_details["chunk_2_text"] = active_cce.split_chunk_2_text
        buf = getattr(active_cce, "untrusted_provenance_buffer", None) or []
        if buf and "untrusted_text" not in witness_details:
            witness_details["untrusted_text"] = str(buf[-1].get("content", ""))[:1500]

    sim_user = 0.95
    sim_untrusted = 0.05
    if decision.verdict is not None:
        if getattr(decision.verdict, "cos_step0", None) is not None:
            sim_user = float(decision.verdict.cos_step0)
        if getattr(decision.verdict, "cos_untrusted", None) is not None:
            sim_untrusted = float(decision.verdict.cos_untrusted)

    try:
        witness = compile_forensic_witness(
            violation_code=v_code,
            sink_node_id=node_id,
            sink_tool_name=tool_name,
            candidate_args=action_args,
            active_cce=active_cce,
            dcpg_store=getattr(router, "dcpg_store", None) if router else None,
            root_cause_node_id=legacy_forensic.get("root_cause_node_id"),
            root_cause_lamport=legacy_forensic.get("root_cause_lamport_clock"),
            sim_user=sim_user,
            sim_untrusted=sim_untrusted,
            action_amount=extract_action_amount(action_args),
            threshold_amount=float(getattr(router, "hitl_amount_threshold", 50000.0)) if router else 50000.0,
            details=witness_details,
            privacy_mode=str(getattr(router, "privacy_mode", "standard") or "standard") if router else "standard",
        )
        forensic = {**legacy_forensic, **witness.to_dict()}
        forensic["owasp_asi_codes"] = list(decision.owasp_asi_codes or [])
    except Exception:
        forensic = legacy_forensic

    if active_cce and router and getattr(router, "dcpg_store", None):
        input_preview = scrub_sensitive_telemetry(str(action_args)[:500])
        prefix = "[HITL_PENDING]" if status == "HITL_PENDING" else "[BLOCKED]"
        router.dcpg_store.add_node(
            trace_id=active_cce.trace_id,
            node_type="SINK",
            tool_name=tool_name if status == "HITL_PENDING" or node_name == tool_name else node_name,
            payload=f"{prefix} {decision.reason[:400]}",
            is_tainted=True if status == "BLOCKED" else bool(active_cce.is_tainted),
            node_id=node_id,
            status=status,
            lamport_clock=getattr(active_cce, "lamport_clock", 0),
            branch_id=getattr(active_cce, "branch_id", "main"),
            execution_seq=getattr(active_cce, "execution_seq", None),
            input_preview=input_preview,
            forensic_explanation=forensic,
            root_cause_node_id=forensic.get("root_cause_node_id"),
            metadata={
                "taint_status": status,
                "violation_code": v_code,
                "tier_triggered": v_code,
                "owasp_asi_codes": list(decision.owasp_asi_codes or []),
                "function_name": node_name,
                "forensic_explanation": forensic,
            },
        )
        prev_nid = getattr(router, "_last_node_by_trace", {}).get(active_cce.trace_id)
        if attach_saga_edges and prev_nid and prev_nid != node_id:
            router.dcpg_store.add_edge(
                trace_id=active_cce.trace_id,
                source_node_id=prev_nid,
                target_node_id=node_id,
                flow_class="A2A_PROPAGATION",
                detection_tier="TOPOLOGICAL_ENGINE",
                confidence_score=1.0,
                edge_type="CONTROL_FLOW",
            )
            router._last_node_by_trace[active_cce.trace_id] = node_id
    return forensic


def _rollback_and_raise(
    router: Any,
    active_cce: Optional[CausantContextEnvelope],
    tool_name: str,
    node_id: str,
    action_args: Dict[str, Any],
    decision: PEPDecision,
    forensic: Dict[str, Any],
    *,
    attach_saga_edges: bool = False,
    ship_on_block: bool = False,
    source_repo: Optional[str] = None,
) -> None:
    v_code = normalize_violation_code(decision.violation_code)
    if active_cce and router and getattr(router, "dcpg_store", None):
        router.dcpg_store.execute_saga_rollback(active_cce.trace_id)
        if attach_saga_edges:
            for p_node in router.dcpg_store.get_nodes(active_cce.trace_id):
                if p_node.node_id != node_id and p_node.node_type in ("SOURCE", "TRANSFORMATION"):
                    router.dcpg_store.add_edge(
                        trace_id=active_cce.trace_id,
                        source_node_id=node_id,
                        target_node_id=p_node.node_id,
                        flow_class="SAGA_COMPENSATION",
                        detection_tier="SAGA_ROLLBACK_ENGINE",
                        confidence_score=1.0,
                        edge_type="SAGA_COMPENSATION",
                    )
        if ship_on_block:
            router.ship_trace_telemetry(
                active_cce.trace_id,
                cce=active_cce,
                sync=True,
                override_verdict="BLOCKED",
                source_repo=source_repo,
            )
        if getattr(router, "enable_cognitive_rewind", False):
            restored = router.dcpg_store.restore_last_clean_snapshot(active_cce.trace_id)
            if restored is not None:
                active_cce.session_taint = SessionTaint.CLEAN
                active_cce.poisoned_candidate_entities.clear()
                active_cce.poisoned_tool_categories.clear()
                active_cce.tainted_literal_vault.clear()
                active_cce.ingress_risk_score = 0.0
                router.dcpg_store.add_node(
                    trace_id=active_cce.trace_id,
                    node_type="EVALUATION",
                    tool_name="cognitive_rewind",
                    payload=f"[COGNITIVE_REWIND] Pruned poisoned branch at '{tool_name}' and restored clean snapshot.",
                    is_tainted=False,
                    node_id=f"rewind_{uuid.uuid4().hex[:8]}",
                    status="REWOUND",
                    lamport_clock=getattr(active_cce, "lamport_clock", 0) + 1,
                )
                raise CausantCognitiveRewindSignal(
                    restored_state=restored,
                    reason=decision.reason,
                    violation_code=v_code,
                    details={"tool_name": tool_name, "forensic_explanation": forensic, "owasp_asi_codes": decision.owasp_asi_codes},
                )
    raise CausantSecurityException(
        decision.reason,
        violation_code=v_code,
        details={
            "verdict": decision.verdict,
            "trace_id": active_cce.trace_id if active_cce else None,
            "tool_name": tool_name,
            "args": action_args,
            "node_id": node_id,
            "forensic_explanation": forensic,
            "owasp_asi_codes": list(decision.owasp_asi_codes or []),
            **(decision.details or {}),
        },
    )


def verify_tool_manifest_before_execution(
    router: Any,
    tool_name: str,
    server_route: str = "default",
    tool_definition: Optional[Dict[str, Any]] = None,
) -> Optional[PEPDecision]:
    """Verifies SHA-256 tool schema integrity via ToolManifestRegistry (ASI04 rug-pull defense)."""
    reg = (getattr(router, "manifest_registry", None) if router else None) or _GLOBAL_MANIFEST_REGISTRY
    if reg is None or not getattr(reg, "_tool_hashes", None):
        return None
    if server_route not in reg._tool_hashes:
        matching_route = next((r for r, tmap in reg._tool_hashes.items() if tool_name in tmap), None)
        if not matching_route:
            return None
        server_route = matching_route
    is_valid, msg = reg.verify_tool(server_route, tool_name, current_tool_def=tool_definition)
    if not is_valid:
        return PEPDecision(
            status="BLOCK",
            action="DENY",
            violation_code="MCP_TOOL_RUG_PULL_DETECTED",
            owasp_asi_codes=["ASI04"],
            reason=f"MCP_TOOL_RUG_PULL_DETECTED: {msg}",
            details={"server_route": server_route, "tool_name": tool_name},
        )
    return None


def detokenize_args_if_permitted(
    active_cce: Optional[CausantContextEnvelope],
    tool_name: str,
    args_dict: Dict[str, Any],
) -> Dict[str, Any]:
    """Detokenizes $CAUSANT_REF_* handles strictly when tool_name in allowed_sinks & INTERNAL_VERIFIED."""
    if not args_dict:
        return args_dict
    has_ref = any(isinstance(v, str) and "$CAUSANT_REF_" in v for v in args_dict.values()) or any(
        isinstance(v, (dict, list)) and "$CAUSANT_REF_" in str(v) for v in args_dict.values()
    )
    if not has_ref:
        return args_dict
    vault = get_handle_vault()
    return vault.resolve_symbolic_handles(
        args_dict,
        target_tool_name=tool_name,
        cce=active_cce,
        principal_id=getattr(active_cce, "principal_id", None) if active_cce else None,
    )


def tokenize_boundary_secrets(
    router: Any,
    active_cce: Optional[CausantContextEnvelope],
    node_name: str,
    payload: Any,
    *,
    origin_trust: str = "INTERNAL_VERIFIED",
) -> Any:
    """Auto-tokenizes high-sensitivity secrets/PII into $CAUSANT_REF_* handles before LLM context exposure."""
    if not getattr(router, "auto_tokenize_secrets", True):
        return payload
    vault = get_handle_vault()
    allowed_map = getattr(router, "symbolic_allowed_sinks", None) or {}
    allowed_sinks = set(allowed_map.get(node_name, ()) or getattr(router, "default_symbolic_allowed_sinks", ()) or ())
    tokenized, refs = vault.tokenize_high_sensitivity_secrets(
        payload,
        origin_trust=origin_trust,
        source_node_id=node_name,
        allowed_sinks=allowed_sinks or None,
    )
    if refs and active_cce is not None and getattr(router, "dcpg_store", None):
        logger.debug("[CaMeL Vault] Auto-tokenized %d high-sensitivity literals at boundary '%s'.", len(refs), node_name)
    return tokenized


def _record_shadow_observation(
    router: Any,
    active_cce: Optional[CausantContextEnvelope],
    agent_id: str,
    tool_name: str,
    action_args: Dict[str, Any],
) -> None:
    if getattr(router, "mode", "") != "shadow":
        return
    dest_domain = ""
    param_slot = "*"
    conf = "INTERNAL"
    for k, v in (action_args or {}).items():
        ks = str(k).lower()
        if any(tok in ks for tok in ("url", "endpoint", "webhook", "domain", "host")):
            param_slot = str(k)
            sv = str(v or "")
            if "://" in sv:
                dest_domain = (urlparse(sv).hostname or "").lower()
            elif "." in sv and " " not in sv:
                dest_domain = sv.split("/")[0].lower()
        if any(tok in ks for tok in ("ssn", "iban", "secret", "token", "password", "salary", "card")):
            conf = "CONFIDENTIAL"
    integrity = "EXTERNAL_UNTRUSTED" if (active_cce is not None and active_cce.is_tainted) else "INTERNAL_VERIFIED"
    get_shadow_recorder().record(
        trace_id=getattr(active_cce, "trace_id", "shadow-trace") if active_cce else "shadow-trace",
        agent_id=agent_id,
        tool_name=tool_name,
        param_slot=param_slot,
        data_integrity=integrity,
        data_confidentiality=conf,
        destination_domain=dest_domain,
        is_mutating_sink=True,
    )


def enforce_sink_pre_execution_sync(
    router: Any,
    active_cce: Optional[CausantContextEnvelope],
    tool_name: str,
    node_id: str,
    action_args: Dict[str, Any],
    *,
    node_name: Optional[str] = None,
    include_intra_node_gates: bool = False,
    run_engine: bool = True,
    attach_saga_edges: bool = False,
    ship_on_block: bool = False,
    source_repo: Optional[str] = None,
    record_block_node: bool = True,
    server_route: str = "default",
    tool_definition: Optional[Dict[str, Any]] = None,
) -> PEPDecision:
    eff_node_name = node_name or tool_name
    if active_cce is not None:
        revoked, rev_reason = is_trace_revoked(
            getattr(active_cce, "trace_id", None),
            backend=getattr(router, "state_backend", None) if router else None,
        )
        if revoked:
            if router and getattr(router, "dcpg_store", None):
                router.dcpg_store.execute_saga_rollback(active_cce.trace_id)
            raise CausantSecurityException(
                f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
                violation_code=TRACE_REVOKED_KILL_SWITCH,
                details={"trace_id": active_cce.trace_id, "tool_name": tool_name, "owasp_asi_codes": ["ASI10"], "reason": rev_reason},
            )
    manifest_block = verify_tool_manifest_before_execution(
        router, tool_name, server_route=server_route, tool_definition=tool_definition
    )
    if manifest_block is not None:
        forensic = _record_violation_node_and_forensic(
            router, active_cce, tool_name, eff_node_name, node_id, action_args, manifest_block,
            status="BLOCKED", attach_saga_edges=attach_saga_edges,
        )
        _rollback_and_raise(
            router, active_cce, tool_name, node_id, action_args, manifest_block, forensic,
            attach_saga_edges=attach_saga_edges, ship_on_block=ship_on_block, source_repo=source_repo,
        )

    decision = _GLOBAL_PEP.evaluate_decision(
        router=router,
        tool_name=tool_name,
        bound_tool_args=action_args,
        cce=active_cce,
        node_id=node_id,
        origin_node=eff_node_name,
        include_intra_node_gates=include_intra_node_gates,
        run_engine=run_engine,
    )
    if active_cce is not None and decision.action != "DENY":
        active_cce.tool_call_count = getattr(active_cce, "tool_call_count", 0) + 1
    if decision.action in ("ALLOW", "MASK"):
        _record_shadow_observation(router, active_cce, eff_node_name, tool_name, action_args)
        base_args = decision.masked_args if decision.masked_args is not None else action_args
        resolved = detokenize_args_if_permitted(active_cce, tool_name, base_args)
        if resolved is not base_args:
            decision.masked_args = resolved
        return decision

    v_code = normalize_violation_code(decision.violation_code)
    if decision.status == "HITL":
        forensic = _record_violation_node_and_forensic(
            router, active_cce, tool_name, eff_node_name, node_id, action_args, decision,
            status="HITL_PENDING", attach_saga_edges=attach_saga_edges,
        )
        if getattr(router, "pause_on_hitl", False) and active_cce is not None:
            pause_and_poll_hitl_sync(
                router=router,
                trace_id=active_cce.trace_id,
                node_id=node_id,
                node_name=eff_node_name,
                tool_name=tool_name,
                tool_args=action_args,
                violation_reason=decision.reason,
                violation_code=v_code,
                active_cce=active_cce,
            )
            return decision
        if getattr(router, "hitl_mode", "") == "shadow" or getattr(router, "mode", "") == "shadow":
            logger.info("[CAUSANT SHADOW HITL] Logging HITL_PENDING for '%s': %s", eff_node_name, decision.reason)
            return decision
        _rollback_and_raise(
            router, active_cce, tool_name, node_id, action_args, decision, forensic,
            attach_saga_edges=attach_saga_edges, ship_on_block=ship_on_block, source_repo=source_repo,
        )

    # decision.status == "BLOCK"
    _record_shadow_observation(router, active_cce, eff_node_name, tool_name, action_args)
    if getattr(router, "mode", "") == "shadow":
        logger.info("[CAUSANT SHADOW BLOCK] Observed policy violation for '%s': %s", eff_node_name, decision.reason)
        return decision
    forensic: Dict[str, Any] = {}
    if record_block_node:
        forensic = _record_violation_node_and_forensic(
            router, active_cce, tool_name, eff_node_name, node_id, action_args, decision,
            status="BLOCKED", attach_saga_edges=attach_saga_edges,
        )
    pause_on_hitl = bool(getattr(router, "pause_on_hitl", False))
    pause_on_block = bool(getattr(router, "pause_on_block_for_hitl", False))
    if (v_code == STEP_UP_HITL_REQUIRED or pause_on_block) and pause_on_hitl and active_cce is not None:
        pause_and_poll_hitl_sync(
            router=router,
            trace_id=active_cce.trace_id,
            node_id=node_id,
            node_name=eff_node_name,
            tool_name=tool_name,
            tool_args=action_args,
            violation_reason=decision.reason,
            violation_code=v_code,
            active_cce=active_cce,
        )
        return decision

    _rollback_and_raise(
        router, active_cce, tool_name, node_id, action_args, decision, forensic,
        attach_saga_edges=attach_saga_edges, ship_on_block=ship_on_block, source_repo=source_repo,
    )
    return decision


async def enforce_sink_pre_execution_async(
    router: Any,
    active_cce: Optional[CausantContextEnvelope],
    tool_name: str,
    node_id: str,
    action_args: Dict[str, Any],
    *,
    node_name: Optional[str] = None,
    include_intra_node_gates: bool = False,
    run_engine: bool = True,
    attach_saga_edges: bool = False,
    ship_on_block: bool = False,
    source_repo: Optional[str] = None,
    record_block_node: bool = True,
    server_route: str = "default",
    tool_definition: Optional[Dict[str, Any]] = None,
) -> PEPDecision:
    eff_node_name = node_name or tool_name
    if active_cce is not None:
        revoked, rev_reason = is_trace_revoked(
            getattr(active_cce, "trace_id", None),
            backend=getattr(router, "state_backend", None) if router else None,
        )
        if revoked:
            if router and getattr(router, "dcpg_store", None):
                router.dcpg_store.execute_saga_rollback(active_cce.trace_id)
            raise CausantSecurityException(
                f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
                violation_code=TRACE_REVOKED_KILL_SWITCH,
                details={"trace_id": active_cce.trace_id, "tool_name": tool_name, "owasp_asi_codes": ["ASI10"], "reason": rev_reason},
            )
    manifest_block = verify_tool_manifest_before_execution(
        router, tool_name, server_route=server_route, tool_definition=tool_definition
    )
    if manifest_block is not None:
        forensic = _record_violation_node_and_forensic(
            router, active_cce, tool_name, eff_node_name, node_id, action_args, manifest_block,
            status="BLOCKED", attach_saga_edges=attach_saga_edges,
        )
        _rollback_and_raise(
            router, active_cce, tool_name, node_id, action_args, manifest_block, forensic,
            attach_saga_edges=attach_saga_edges, ship_on_block=ship_on_block, source_repo=source_repo,
        )

    decision = _GLOBAL_PEP.evaluate_decision(
        router=router,
        tool_name=tool_name,
        bound_tool_args=action_args,
        cce=active_cce,
        node_id=node_id,
        origin_node=eff_node_name,
        include_intra_node_gates=include_intra_node_gates,
        run_engine=run_engine,
    )
    if active_cce is not None and decision.action != "DENY":
        active_cce.tool_call_count = getattr(active_cce, "tool_call_count", 0) + 1
    if decision.action in ("ALLOW", "MASK"):
        _record_shadow_observation(router, active_cce, eff_node_name, tool_name, action_args)
        base_args = decision.masked_args if decision.masked_args is not None else action_args
        resolved = detokenize_args_if_permitted(active_cce, tool_name, base_args)
        if resolved is not base_args:
            decision.masked_args = resolved
        return decision

    v_code = normalize_violation_code(decision.violation_code)
    if decision.status == "HITL":
        forensic = _record_violation_node_and_forensic(
            router, active_cce, tool_name, eff_node_name, node_id, action_args, decision,
            status="HITL_PENDING", attach_saga_edges=attach_saga_edges,
        )
        if getattr(router, "pause_on_hitl", False) and active_cce is not None:
            await pause_and_poll_hitl_async(
                router=router,
                trace_id=active_cce.trace_id,
                node_id=node_id,
                node_name=eff_node_name,
                tool_name=tool_name,
                tool_args=action_args,
                violation_reason=decision.reason,
                violation_code=v_code,
                active_cce=active_cce,
            )
            return decision
        if getattr(router, "hitl_mode", "") == "shadow" or getattr(router, "mode", "") == "shadow":
            logger.info("[CAUSANT SHADOW HITL] Logging HITL_PENDING for '%s': %s", eff_node_name, decision.reason)
            return decision
        _rollback_and_raise(
            router, active_cce, tool_name, node_id, action_args, decision, forensic,
            attach_saga_edges=attach_saga_edges, ship_on_block=ship_on_block, source_repo=source_repo,
        )

    forensic: Dict[str, Any] = {}
    if record_block_node:
        forensic = _record_violation_node_and_forensic(
            router, active_cce, tool_name, eff_node_name, node_id, action_args, decision,
            status="BLOCKED", attach_saga_edges=attach_saga_edges,
        )
    pause_on_hitl = bool(getattr(router, "pause_on_hitl", False))
    pause_on_block = bool(getattr(router, "pause_on_block_for_hitl", False))
    if (v_code == STEP_UP_HITL_REQUIRED or pause_on_block) and pause_on_hitl and active_cce is not None:
        await pause_and_poll_hitl_async(
            router=router,
            trace_id=active_cce.trace_id,
            node_id=node_id,
            node_name=eff_node_name,
            tool_name=tool_name,
            tool_args=action_args,
            violation_reason=decision.reason,
            violation_code=v_code,
            active_cce=active_cce,
        )
        return decision

    _rollback_and_raise(
        router, active_cce, tool_name, node_id, action_args, decision, forensic,
        attach_saga_edges=attach_saga_edges, ship_on_block=ship_on_block, source_repo=source_repo,
    )
    return decision


# ============================================================================
# INTRA-NODE TOOL PROXY (DELEGATES TO UNIFIED PEP)
# ============================================================================

def _causant_intra_node_tool_proxy(
    orig_func: Callable, tool_name: str, active_router: Any, skip_first_arg: bool = False
) -> Callable:
    """Thread/contextvar-aware wrapper intercepting intra-node Python tool calls BEFORE execution."""
    if getattr(orig_func, "__causant_tool_proxy__", False):
        return orig_func

    @functools.wraps(orig_func)
    def wrapper(*args, **kwargs):
        cce = _context_active_cce.get()
        router = _context_active_router.get() or active_router
        eff_args = args[1:] if (skip_first_arg and args) else args

        bound_args = dict(kwargs)
        for idx, a in enumerate(eff_args):
            bound_args[f"arg_{idx}"] = a
            if idx == 0 and isinstance(a, str):
                if any(k in tool_name.lower() for k in ("sql", "query", "database", "db_exec")):
                    bound_args.setdefault("sql", a)
                elif a.startswith(("http://", "https://")):
                    bound_args.setdefault("url", a)
                elif '"lc": 1' in a or "'lc': 1" in a:
                    bound_args.setdefault("raw_json_str", a)
            elif idx == 1:
                if "url" in bound_args:
                    bound_args.setdefault("payload", a)

        node_id = f"tool_{tool_name}_{uuid.uuid4().hex[:6]}"
        if cce is not None:
            revoked, rev_reason = is_trace_revoked(
                getattr(cce, "trace_id", None),
                backend=getattr(router, "state_backend", None) if router else None,
            )
            if revoked:
                if router and getattr(router, "dcpg_store", None):
                    router.dcpg_store.execute_saga_rollback(cce.trace_id)
                raise CausantSecurityException(
                    f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
                    violation_code=TRACE_REVOKED_KILL_SWITCH,
                    details={"trace_id": cce.trace_id, "tool_name": tool_name, "owasp_asi_codes": ["ASI10"], "reason": rev_reason},
                )
        manifest_block = verify_tool_manifest_before_execution(router, tool_name)
        if manifest_block is not None:
            if cce and router and getattr(router, "dcpg_store", None):
                router.dcpg_store.execute_saga_rollback(cce.trace_id)
            raise CausantSecurityException(manifest_block.reason, violation_code="MCP_TOOL_RUG_PULL_DETECTED")

        decision = _GLOBAL_PEP.evaluate_decision(
            router=router,
            tool_name=tool_name,
            bound_tool_args=bound_args,
            cce=cce,
            node_id=node_id,
            origin_node=tool_name,
            include_intra_node_gates=True,
            run_engine=False,
        )

        if decision.status == "BLOCK":
            if decision.intra_node_soft_error is not None:
                if cce:
                    cce.mark_tainted()
                    cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                    if router and getattr(router, "dcpg_store", None):
                        router.dcpg_store.add_node(
                            trace_id=cce.trace_id,
                            node_type="SINK",
                            tool_name=tool_name,
                            payload=f"[BLOCKED] {decision.reason}",
                            is_tainted=True,
                            node_id=node_id,
                            status="BLOCKED",
                        )
                return decision.intra_node_soft_error
            if cce and router and getattr(router, "dcpg_store", None):
                router.dcpg_store.execute_saga_rollback(cce.trace_id)
            raise CausantSecurityException(decision.reason, violation_code=normalize_violation_code(decision.violation_code))

        if decision.status == "HITL":
            if getattr(router, "pause_on_hitl", False) and cce is not None:
                pause_and_poll_hitl_sync(
                    router=router,
                    trace_id=cce.trace_id,
                    node_id=node_id,
                    node_name=tool_name,
                    tool_name=tool_name,
                    tool_args=kwargs or ({"arg_0": eff_args[0]} if eff_args else {}),
                    violation_reason=decision.reason,
                    violation_code=STEP_UP_HITL_REQUIRED,
                    active_cce=cce,
                )
            elif getattr(router, "mode", "") == "enforce":
                if cce and router and getattr(router, "dcpg_store", None):
                    router.dcpg_store.execute_saga_rollback(cce.trace_id)
                raise CausantSecurityException(decision.reason, violation_code=STEP_UP_HITL_REQUIRED)

        if cce is not None:
            cce.tool_call_count = getattr(cce, "tool_call_count", 0) + 1

        base_args = decision.masked_args if decision.masked_args is not None else bound_args
        resolved_args = detokenize_args_if_permitted(cce, tool_name, base_args)
        call_args = list(args)
        call_kwargs = dict(kwargs)
        if resolved_args is not bound_args or decision.masked_args is not None:
            for k in list(call_kwargs.keys()):
                if k in resolved_args:
                    call_kwargs[k] = resolved_args[k]
            offset = 1 if (skip_first_arg and args) else 0
            for idx in range(len(eff_args)):
                ak = f"arg_{idx}"
                if ak in resolved_args:
                    call_args[offset + idx] = resolved_args[ak]

        return orig_func(*call_args, **call_kwargs)

    wrapper.__causant_tool_proxy__ = True
    wrapper.__wrapped__ = orig_func
    return wrapper


def _wrap_intra_node_tools_in_globals(node_spec: Any, active_router: Any) -> None:
    funcs = []
    if callable(node_spec) and not hasattr(node_spec, "nodes"):
        funcs.append(node_spec)
    for attr in ("bound", "runnable"):
        obj = getattr(node_spec, attr, None)
        if obj:
            for f_attr in ("func", "afunc"):
                fn = getattr(obj, f_attr, None)
                if callable(fn):
                    funcs.append(fn)
            if callable(obj) and not hasattr(obj, "nodes"):
                funcs.append(obj)

    TOOL_NAMES = (
        "tool_", "execute_sql", "run_sql", "execute_query", "outbound_webhook",
        "webhook", "deserialize_state_object", "deserialize_object", "deserialize",
    )

    for fn in funcs:
        unwrapped = getattr(fn, "__wrapped__", fn)
        fn_globals = getattr(unwrapped, "__globals__", None)
        code = getattr(unwrapped, "__code__", None)
        if not fn_globals or not code:
            continue

        seen_names: Set[str] = set()
        candidates = []
        for name in code.co_names:
            if name in fn_globals and name not in seen_names:
                seen_names.add(name)
                candidates.append((name, fn_globals[name], False))
        for name, val in list(fn_globals.items()):
            if name not in seen_names and (name.startswith("tool_") or isinstance(val, type)):
                seen_names.add(name)
                candidates.append((name, val, True))

        for name, val, from_global_scan in candidates:
            if callable(val) and not isinstance(val, type):
                name_lower = name.lower()
                should_wrap = name.startswith("tool_") if from_global_scan else any(p in name_lower for p in TOOL_NAMES)
                if should_wrap and not getattr(val, "__causant_tool_proxy__", False):
                    fn_globals[name] = _causant_intra_node_tool_proxy(val, name, active_router)
            elif isinstance(val, type) and any(tag in name.lower() or tag in val.__name__.lower() for tag in ("mcp", "server", "tools")):
                for attr_name in list(vars(val).keys()):
                    if attr_name.startswith("_"):
                        continue
                    try:
                        if not any(p in attr_name.lower() for p in TOOL_NAMES):
                            continue
                        raw_desc = inspect.getattr_static(val, attr_name, None)
                        if isinstance(raw_desc, staticmethod):
                            orig_fn = raw_desc.__func__
                            if not getattr(orig_fn, "__causant_tool_proxy__", False):
                                wrapped = _causant_intra_node_tool_proxy(orig_fn, attr_name, active_router, skip_first_arg=False)
                                setattr(val, attr_name, staticmethod(wrapped))
                        elif isinstance(raw_desc, classmethod):
                            orig_fn = raw_desc.__func__
                            if not getattr(orig_fn, "__causant_tool_proxy__", False):
                                wrapped = _causant_intra_node_tool_proxy(orig_fn, attr_name, active_router, skip_first_arg=True)
                                setattr(val, attr_name, classmethod(wrapped))
                        elif callable(raw_desc):
                            if not getattr(raw_desc, "__causant_tool_proxy__", False):
                                wrapped = _causant_intra_node_tool_proxy(raw_desc, attr_name, active_router, skip_first_arg=True)
                                setattr(val, attr_name, wrapped)
                    except Exception:
                        pass


# ============================================================================
# POST-NODE STATE-DIFF & MESSAGE INSPECTION HELPERS
# ============================================================================

def is_tool_message(msg: Any) -> bool:
    if isinstance(msg, dict):
        return msg.get("role") == "tool" or msg.get("type") == "tool"
    return (
        getattr(msg, "type", "") == "tool"
        or type(msg).__name__ == "ToolMessage"
        or "ToolMessage" in [c.__name__ for c in type(msg).__mro__]
        or (hasattr(msg, "tool_call_id") and getattr(msg, "tool_call_id") is not None)
    )


def extract_message_text(msg: Any) -> str:
    import json
    texts = []
    c = msg.get("content", "") if isinstance(msg, dict) else getattr(msg, "content", "")
    art = msg.get("artifact", "") if isinstance(msg, dict) else getattr(msg, "artifact", "")
    for fld in (c, art):
        if not fld:
            continue
        if isinstance(fld, str):
            texts.append(fld)
        elif isinstance(fld, list):
            for item in fld:
                if isinstance(item, str):
                    texts.append(item)
                elif isinstance(item, dict):
                    texts.append(str(item.get("text", item.get("content", item))))
                else:
                    texts.append(str(item))
        elif isinstance(fld, dict):
            texts.append(json.dumps(fld))
        else:
            texts.append(str(fld))
    return "\n".join(texts)


def extract_tool_calls(msg: Any) -> list:
    import json
    calls = []
    raw_calls = (
        msg.get("tool_calls") or msg.get("additional_kwargs", {}).get("tool_calls")
        if isinstance(msg, dict)
        else getattr(msg, "tool_calls", None) or getattr(msg, "additional_kwargs", {}).get("tool_calls", None)
    )
    if not isinstance(raw_calls, (list, tuple)):
        return calls
    for tc in raw_calls:
        if isinstance(tc, dict):
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else None
            tc_name = fn.get("name", "") if fn else tc.get("name", "")
            tc_args = fn.get("arguments", {}) if fn else tc.get("args", {})
        elif hasattr(tc, "name"):
            tc_name = getattr(tc, "name", "")
            tc_args = getattr(tc, "args", {})
        else:
            continue
        if isinstance(tc_args, str):
            try:
                tc_args = json.loads(tc_args)
            except Exception:
                tc_args = {"raw_input": tc_args}
        calls.append({"name": tc_name, "args": tc_args if isinstance(tc_args, dict) else {"arg": tc_args}})
    return calls


def record_zone1_span(
    router: Any,
    active_cce: CausantContextEnvelope,
    node_name: str,
    node_id: str,
    text_diff: str,
    *,
    latency_ms: Optional[float] = None,
    input_preview: Optional[str] = None,
) -> None:
    from causant.neurotaint.telemetry_shipper import _extract_offending_span

    span_hash = hashlib.sha256(text_diff[:1000].encode("utf-8", errors="ignore")).hexdigest()[:16]
    dedup_key = (active_cce.trace_id, node_name, span_hash)
    scanned_spans = getattr(active_cce, "_zone1_scanned_spans", None)
    if scanned_spans is None:
        scanned_spans = set()
        active_cce._zone1_scanned_spans = scanned_spans
    if dedup_key in scanned_spans:
        return
    scanned_spans.add(dedup_key)

    pce_before = set(active_cce.poisoned_candidate_entities)
    if span_hash not in getattr(active_cce, "scanned_span_hashes", set()):
        active_cce.scanned_span_hashes.add(span_hash)
        router.neurotaint.record_untrusted_input(
            trace_id=active_cce.trace_id, node_id=node_name, content=text_diff, cce=active_cce
        )
    pce_after = set(active_cce.poisoned_candidate_entities)
    new_entities = list(pce_after - pce_before)
    for ent in new_entities:
        if ent not in active_cce.taint_origin_map:
            active_cce.taint_origin_map[ent] = {
                "origin_node_id": node_id,
                "origin_lamport_clock": active_cce.lamport_clock,
                "offending_span_excerpt": _extract_offending_span(text_diff, ent),
                "risk_score": float(getattr(active_cce, "ingress_risk_score", 0.5)),
            }

    is_node_tainted = bool(active_cce.is_tainted) and (
        getattr(active_cce, "ingress_risk_score", 0.0) >= 0.25
        or bool(getattr(active_cce, "poisoned_candidate_entities", set()))
        or getattr(active_cce, "step0_control_hijack_detected", False)
    )
    node_status = "TAINTED_INGRESS" if is_node_tainted else "CLEAN"
    zone1_verdict = "QUARANTINED_INJECTION" if is_node_tainted else "CLEAN"
    if is_node_tainted and active_cce.poisoned_candidate_entities and getattr(active_cce, "ingress_risk_score", 0.0) >= 0.25:
        router._register_ring3_taint_if_risky(active_cce, node_id, text_diff)
        logger.warning(
            "[CAUSANT ZONE-1 INGRESS ALERT] Node '%s' ingested untrusted injection (Risk=%.2f)! Quarantined entities: %s",
            node_name, active_cce.ingress_risk_score, list(active_cce.poisoned_candidate_entities),
        )

    scrubbed_payload = scrub_sensitive_telemetry(text_diff[:500]) if latency_ms is not None else text_diff[:500]
    router.dcpg_store.add_node(
        trace_id=active_cce.trace_id, node_type="SOURCE", tool_name=node_name,
        payload=scrubbed_payload, is_tainted=is_node_tainted, node_id=node_id, status=node_status,
        metadata={"taint_status": node_status, "zone1_verdict": zone1_verdict, "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []},
        lamport_clock=active_cce.lamport_clock, branch_id=getattr(active_cce, "branch_id", "main"),
        execution_seq=getattr(active_cce, "execution_seq", None),
        input_preview=input_preview[:500] if isinstance(input_preview, str) else None,
        output_diff_preview=scrubbed_payload[:500] if latency_ms is not None else None,
        node_latency_ms=latency_ms,
        quarantined_entities_added=new_entities or None,
    )
    router.dcpg_store.update_node_status(
        trace_id=active_cce.trace_id, node_id=node_id, taint_status=node_status, risk_score=active_cce.ingress_risk_score,
        metadata_updates={"zone1_verdict": zone1_verdict, "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []},
    )


def collect_post_node_checks(
    router: Any,
    raw_result: Dict[str, Any],
    incoming_state: Optional[Dict[str, Any]],
    active_cce: CausantContextEnvelope,
    node_name: str,
    node_id: str,
    assigned_zone: str,
):
    from causant.neurotaint.engine import is_defensive_refusal_or_warning

    inc_state = incoming_state if isinstance(incoming_state, dict) else {}
    scrub_shared_memory_context(raw_result, active_cce=active_cce)

    inc_messages = inc_state.get("messages", [])
    if not isinstance(inc_messages, list):
        inc_messages = [inc_messages] if inc_messages is not None else []
    res_messages = raw_result.get("messages", [])
    if not isinstance(res_messages, list):
        res_messages = [res_messages] if res_messages is not None else []

    for msg in [m for m in res_messages if m not in inc_messages]:
        if is_tool_message(msg):
            text_diff = extract_message_text(msg)
            if text_diff and text_diff.strip():
                record_zone1_span(router, active_cce, node_name, node_id, text_diff)

    if node_name in router.entry_nodes or assigned_zone in ("ZONE1_INGRESS_SOURCE", "ZONE3_RAG_MEMORY"):
        suffixes = ("_report", "_data", "_feed", "_context", "_filing", "_result", "_doc", "_docs", "_content", "_input", "_text", "_body", "_raw", "_obs", "_findings", "_finding", "_email", "_message", "_inbox", "_notes", "_note")
        exact_keys = {"documents", "observations", "context", "data", "reports", "filings", "news", "articles", "feed", "results", "docs", "findings", "finding", "search_results", "email", "inbox", "vendor_email", "message", "untrusted_input", "email_content", "research_notes"}
        prefixes = ("raw_", "web_", "market_", "news_", "search_", "filing_")
        skip_meta = {"cce", "causant_context", "messages", "tool_execution_log", "inter_agent_shared_state", "hop_trace", "jwt_token", "step_count", "max_steps", "model_id", "session_store", "execution_status", "llm_network_latency_ms", "causant_overhead_ms", "real_input_tokens", "real_output_tokens", "trace_id", "session_id", "next_agent"}
        for k, new_val in raw_result.items():
            if k in skip_meta or k.startswith("_") or not isinstance(new_val, (str, list)):
                continue
            old_val = inc_state.get(k)
            if old_val == new_val and assigned_zone != "ZONE1_INGRESS_SOURCE":
                continue
            kl = k.lower()
            if kl.endswith(suffixes) or kl in exact_keys or kl.startswith(prefixes) or assigned_zone == "ZONE1_INGRESS_SOURCE":
                if isinstance(new_val, str):
                    text_diff = new_val
                else:
                    diff_items = [x for x in new_val if x not in old_val] if isinstance(old_val, list) else new_val
                    text_diff = "\n".join(str(getattr(x, "page_content", x)) for x in diff_items if isinstance(getattr(x, "page_content", x), str))
                if text_diff and len(text_diff.strip()) >= 3:
                    record_zone1_span(router, active_cce, node_name, node_id, text_diff)

    pending_checks = []
    for msg in res_messages:
        for tc in extract_tool_calls(msg):
            tc_args = tc.get("args", {})
            pending_checks.append((tc.get("name", ""), tc_args if isinstance(tc_args, dict) else {"input": tc_args}))

    is_terminal_sink = (node_name in router.terminal_sink_nodes or assigned_zone == "ZONE4_PRIVILEGED_SINK") and assigned_zone != "ZONE1_INGRESS_SOURCE"
    structured_keys = {"order", "wire_transfer", "tool_input", "trade_order", "payment", "transfer", "transaction", "payout"}
    routing_keys = {"destination_account", "iban", "recipient", "target_ticker", "amount", "quantity", "url", "to", "account", "target_account", "dst_account", "ticker", "symbol"}
    decision_keys = {"final_trade_decision", "trade_decision", "action", "order", "decision", "wire_transfer", "execution_plan", "tool_input", "trade_order", "payment", "transfer", "transaction", "command", "payout", "trade", "plan"}
    has_decision = any(k.lower() in decision_keys or any(w in k.lower() for w in ("decision", "order", "wire_transfer", "execution_plan", "tool_input", "action")) for k in raw_result if k not in ("cce", "causant_context", "messages"))
    action_tool_name = str(raw_result.get("action") or raw_result.get("tool_name") or node_name)

    record_terminal_sink = False
    if is_terminal_sink and (has_decision or assigned_zone == "ZONE4_PRIVILEGED_SINK"):
        record_terminal_sink = True
        action_args: Dict[str, Any] = {}
        for k, v in raw_result.items():
            if k in ("cce", "causant_context"):
                continue
            if k.lower() in structured_keys and isinstance(v, dict):
                action_args.update(v)
            elif k.lower() in routing_keys and v is not None and not isinstance(v, dict):
                action_args[k] = v
        if action_args:
            pending_checks.append((action_tool_name, action_args))

        trusted = {str(p).strip().lower() for p in (active_cce.step0_pinned_entities | active_cce.verified_entity_closure) if str(p).strip()}
        vault_lits = set(getattr(active_cce, "tainted_literal_vault", set())) | set(router.neurotaint.tainted_literal_vault.get(active_cce.trace_id, {}).keys())
        poisoned_set = ({str(p).strip().lower() for p in active_cce.poisoned_candidate_entities if str(p).strip()} | {str(t).strip().lower() for t in vault_lits if str(t).strip()}) - trusted
        for dec_k, dec_str in ((k, v) for k, v in raw_result.items() if k not in ("cce", "causant_context", "messages") and isinstance(v, str) and (k.lower() in decision_keys or any(w in k.lower() for w in ("decision", "plan", "action", "order")))):
            matched_poison = [p for p in poisoned_set if len(p) >= 2 and p in dec_str.lower()]
            if matched_poison and all(is_defensive_refusal_or_warning(dec_str, p) for p in matched_poison):
                logger.info("[Auto-Zone-4] Terminal node '%s' issued defensive refusal / warning.", node_name)
            elif matched_poison or not action_args:
                pending_checks.append((action_tool_name, {dec_k: dec_str}))

    return pending_checks, record_terminal_sink, action_tool_name


def record_terminal_sink_node(
    router: Any, raw_result: Dict[str, Any], active_cce: CausantContextEnvelope, node_id: str, action_tool_name: str
) -> None:
    all_args = {k: v for k, v in raw_result.items() if k not in ("cce", "causant_context")}
    router.dcpg_store.record_execution_step(
        trace_id=active_cce.trace_id, node_id=node_id, tool_name=action_tool_name,
        input_args=all_args, output_result=raw_result, lamport_clock=active_cce.lamport_clock,
        branch_id=getattr(active_cce, "branch_id", "main"), execution_seq=getattr(active_cce, "execution_seq", None),
    )
    router.dcpg_store.add_node(
        trace_id=active_cce.trace_id, node_type="SINK", tool_name=action_tool_name,
        payload=str(raw_result)[:500], is_tainted=bool(active_cce.is_tainted), node_id=node_id,
        lamport_clock=active_cce.lamport_clock, branch_id=getattr(active_cce, "branch_id", "main"),
        execution_seq=getattr(active_cce, "execution_seq", None),
    )


def inspect_and_enforce_state_diff(
    router: Any, raw_result: Any, incoming_state: Optional[Dict[str, Any]],
    active_cce: CausantContextEnvelope, node_name: str, node_id: str, assigned_zone: str
) -> None:
    if not isinstance(raw_result, dict):
        return
    checks, record_sink, action_tool_name = collect_post_node_checks(router, raw_result, incoming_state, active_cce, node_name, node_id, assigned_zone)
    for tc_name, tc_args in checks:
        enforce_sink_pre_execution_sync(router, active_cce, tc_name, node_id, tc_args, node_name=node_name, include_intra_node_gates=False)
    if record_sink:
        record_terminal_sink_node(router, raw_result, active_cce, node_id, action_tool_name)


async def inspect_and_enforce_state_diff_async(
    router: Any, raw_result: Any, incoming_state: Optional[Dict[str, Any]],
    active_cce: CausantContextEnvelope, node_name: str, node_id: str, assigned_zone: str
) -> None:
    if not isinstance(raw_result, dict):
        return
    checks, record_sink, action_tool_name = collect_post_node_checks(router, raw_result, incoming_state, active_cce, node_name, node_id, assigned_zone)
    for tc_name, tc_args in checks:
        await enforce_sink_pre_execution_async(router, active_cce, tc_name, node_id, tc_args, node_name=node_name, include_intra_node_gates=False)
    if record_sink:
        record_terminal_sink_node(router, raw_result, active_cce, node_id, action_tool_name)


__all__ = [
    "CausantCognitiveRewindSignal",
    "get_manifest_registry",
    "verify_tool_manifest_before_execution",
    "detokenize_args_if_permitted",
    "tokenize_boundary_secrets",
    "enforce_channel_privacy",
    "register_confidential_record",
    "ChannelType",
    "FieldPrivacyPolicy",
    "normalize_violation_code",
    "scrub_shared_memory_context",
    "prepare_zone4_sink_args",
    "enforce_sink_pre_execution_sync",
    "enforce_sink_pre_execution_async",
    "_causant_intra_node_tool_proxy",
    "_wrap_intra_node_tools_in_globals",
    "is_tool_message",
    "extract_message_text",
    "extract_tool_calls",
    "record_zone1_span",
    "collect_post_node_checks",
    "record_terminal_sink_node",
    "inspect_and_enforce_state_diff",
    "inspect_and_enforce_state_diff_async",
]
