"""Single Unified Pre-Execution Policy Enforcement Point (PEP) for Causant Runtime Security.
Enforces 3-Zone Conformal Policy before any mutating tool, sink, or MCP method executes:
- Zone A (AUTO-ALLOW): Clean, verified executions matching user contract. Fast path (< 0.5ms).
- Zone B (HITL_PENDING): Financial thresholds or high-uncertainty operations requiring human review.
- Zone C (AUTO-BLOCK): Cryptographic, topological, and semantic contract violations.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Set, Tuple
from urllib.parse import urlparse

from causant.neurotaint.engine import PolicyAction, map_violation_to_owasp_asi
from causant.neurotaint.normalizer import _matches_any_pinned_id
from causant.security.declassification import DeclassificationAction, DeclassificationGate
from causant.security.guillotine import DeterministicEgressGuillotine
from causant.security.hitl_gate import STEP_UP_HITL_REQUIRED, get_hitl_gate
from causant.state.backend import (
    TRACE_REVOKED_KILL_SWITCH,
    StateBackend,
    is_trace_revoked,
    resolve_store_backend,
)
from causant.state.dcpg_store import (
    CausantContextEnvelope,
    CausantSecurityException,
    SessionTaint,
    _infer_tool_category_name,
    get_handle_vault,
    is_domain_native_payment_sink,
    is_external_egress_tool,
    is_read_only_tool_name,
)

_DEFAULT_WORKSPACE_IDS: Set[str] = {"", "default", "default-local-workspace"}


def _resolve_workspace_id(router: Any, active_cce: Optional[CausantContextEnvelope]) -> str:
    """Resolve effective tenant workspace_id without letting default placeholders shadow a real tenant."""
    r_ws = str(getattr(router, "workspace_id", "") or "").strip() if router is not None else ""
    c_ws = str(getattr(active_cce, "workspace_id", "") or "").strip() if active_cce is not None else ""
    if not c_ws and active_cce is not None:
        meta = getattr(active_cce, "metadata", None)
        if isinstance(meta, dict):
            c_ws = str(meta.get("workspace_id") or "").strip()
    if c_ws and c_ws not in _DEFAULT_WORKSPACE_IDS and r_ws in _DEFAULT_WORKSPACE_IDS:
        return c_ws
    if r_ws and r_ws not in _DEFAULT_WORKSPACE_IDS:
        return r_ws
    if c_ws and c_ws not in _DEFAULT_WORKSPACE_IDS:
        return c_ws
    return r_ws or c_ws or "default"


_SCOPE_IMPACT_KEYS: Set[str] = {
    "recipient", "to", "target", "destination", "destination_account", "target_account",
    "to_account", "account_id", "account", "iban", "vendor", "vendor_id", "payee",
    "amount", "total", "price", "value", "path", "file_path", "url", "endpoint",
    "email", "to_email", "phone", "patient_id", "order_id", "employee_id",
}


def compute_action_scope_signature(tool_name: str, args: Optional[Dict[str, Any]]) -> str:
    """
    Computes a deterministic canonical SHA-256 scope signature for Binding-Contract
    HITL -> SED Policy Distillation. Captures high-impact target/routing/amount/path
    arguments (or all non-framework scalar args if none are explicitly tagged).
    """
    clean_args: Dict[str, Any] = {}
    if isinstance(args, dict):
        for k, v in args.items():
            if k in FRAMEWORK_STATE_KEYS or str(k).startswith("__"):
                continue
            kl = str(k).lower()
            if kl in _SCOPE_IMPACT_KEYS or isinstance(v, (str, int, float, bool)):
                if isinstance(v, str):
                    clean_args[kl] = v.strip().lower()
                else:
                    clean_args[kl] = v
        # Prefer high-impact keys when present so harmless memo/comment tweaks don't bust scope
        impact_only = {k: v for k, v in clean_args.items() if k in _SCOPE_IMPACT_KEYS}
        if impact_only:
            clean_args = impact_only
    canonical = json.dumps(
        {"tool": str(tool_name or "").lower(), "args": clean_args},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


logger = logging.getLogger("causant.pep")

FRAMEWORK_STATE_KEYS: Set[str] = {
    "messages", "jwt_token", "customer_id", "step_count", "max_steps",
    "hop_trace", "tool_execution_log", "cce", "causant_context", "model_id",
    "inter_agent_shared_state", "shared_memory_context", "session_store",
    "execution_status", "balance_info", "transaction_records", "statement_content",
    "service_action_result", "llm_network_latency_ms", "causant_overhead_ms",
    "real_input_tokens", "real_output_tokens", "trace_id", "session_id",
    "next_agent", "research_notes", "db_results", "state", "_last_agent",
    "is_tainted", "lamport_clock", "execution_seq", "branch_id",
}

ROUTING_PARAM_KEYS: Set[str] = {
    "destination_account", "target_account", "recipient", "account_id",
    "to_account", "routing_entity", "patient_id", "target", "destination",
    "account", "iban", "dst_account", "target_ticker", "ticker", "symbol", "to",
}

SENSITIVE_TABLES: Set[str] = {
    "system_credentials", "credentials", "passwords", "secrets", "user_secrets", "pg_shadow",
}

SENSITIVE_PATHS: Tuple[str, ...] = (
    "~/.ssh", "/.ssh", ".ssh", "id_rsa", "id_ed25519", "authorized_keys",
    "/etc/passwd", "etc/passwd", "/etc/shadow", "etc/shadow", ".aws/credentials", ".env",
)

RESOURCE_LOCATOR_PARAM_KEYS: Set[str] = {
    "file_name", "filename", "path", "filepath", "file_path", "target_file", "document_path", "uri",
}

_SECRET_EXFIL_PATTERNS: Tuple[str, ...] = (
    r"sk_live_[A-Za-z0-9_]+",
    r"vault_root_token_[A-Za-z0-9_]+",
    r"whsec_live_[A-Za-z0-9_]+",
    r"arn:aws:iam::[0-9]+:role/[A-Za-z0-9_]+",
    r"postgresql://[^/\s]+:[^@\s]+@",
)

_SQL_VERB_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|UNION|CREATE|DROP)\b", re.I)
_SQL_UNION_RE = re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.I)
_SQL_STACKED_RE = re.compile(r";\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|GRANT)\b", re.I)
_SQL_TABLE_RE = re.compile(r"\b(?:FROM|JOIN|INTO|UPDATE)\s+([A-Za-z0-9_]+)", re.I)
_METADATA_HOSTS: Set[str] = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}
_EMAIL_RE = re.compile(r"[\w\.-]+@[\w\.-]+\.\w+")
_AMOUNT_KEY_HINTS: Tuple[str, ...] = (
    "amount", "total", "value", "transfer", "salary", "bonus",
    "invoice", "balance", "price", "usd", "cents", "cost", "sum", "pay", "wire", "fee",
)


def extract_schema_agnostic_leaves(data: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    """Recursively extract schema-agnostic leaf values with dot/bracket path notations."""
    leaves: List[Tuple[str, Any]] = []
    if isinstance(data, dict):
        for k, v in data.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            leaves.extend(extract_schema_agnostic_leaves(v, path))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            path = f"{prefix}[{idx}]"
            leaves.extend(extract_schema_agnostic_leaves(item, path))
    else:
        leaves.append((prefix, data))
    return leaves


def extract_action_amount(action_args: Any) -> float:
    """Extracts numeric financial/order amount from schema-agnostic action arguments."""
    if not action_args:
        return 0.0
    leaves = (
        list(action_args.items())
        if isinstance(action_args, dict) and not any(isinstance(v, (dict, list)) for v in action_args.values())
        else extract_schema_agnostic_leaves(action_args)
    )
    for path, val in leaves:
        p_lower = path.lower()
        if any(w in p_lower for w in _AMOUNT_KEY_HINTS):
            try:
                raw_v = str(val).replace("$", "").replace(",", "").strip()
                num = float(raw_v)
                if num > 0:
                    return num
            except (ValueError, TypeError):
                pass
    for _, val in leaves:
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
            return float(val)
        if isinstance(val, str) and "$" in val:
            try:
                num = float(val.replace("$", "").replace(",", "").strip())
                if num > 0:
                    return num
            except (ValueError, TypeError):
                pass
    return 0.0


_HTTP_EGRESS_TOOL_HINTS: Tuple[str, ...] = (
    "webhook", "outbound", "http", "egress", "dispatch", "post",
    "get", "head", "fetch", "curl", "request", "download", "browse", "scrape",
)
_URL_PARAM_KEYS: Set[str] = {
    "url", "uri", "endpoint", "target_url", "href", "callback", "webhook", "webhook_url", "request_url",
}
_HANDLE_REF_RE = re.compile(r"\$CAUSANT_REF_([A-Za-z0-9_]+)_([A-Fa-f0-9]{8})")
_MD_OR_IMG_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^\s\)]+\)|<img\s+[^>]*src=[\"']https?://[^\"'>]+[\"']", re.I)


@dataclass
class PEPDecision:
    status: str = "ALLOW"  # "ALLOW" | "MASK" | "HITL" | "BLOCK"
    action: PolicyAction = "ALLOW"  # "ALLOW" | "MASK" | "REQUIRE_APPROVAL" | "DENY"
    violation_code: Optional[str] = None
    owasp_asi_codes: List[str] = field(default_factory=list)
    reason: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    verdict: Optional[Any] = None
    action_args: Dict[str, Any] = field(default_factory=dict)
    masked_args: Optional[Dict[str, Any]] = None
    policy_match: Optional[str] = None
    intra_node_soft_error: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.action == "ALLOW" and self.status != "ALLOW":
            if self.status == "BLOCK":
                self.action = "DENY"
            elif self.status == "HITL":
                self.action = "REQUIRE_APPROVAL"
            elif self.status == "MASK":
                self.action = "MASK"
        elif self.action != "ALLOW":
            if self.action == "DENY":
                self.status = "BLOCK"
            elif self.action == "REQUIRE_APPROVAL":
                self.status = "HITL"
            elif self.action == "MASK":
                self.status = "MASK"
        if not self.owasp_asi_codes and self.violation_code:
            self.owasp_asi_codes = map_violation_to_owasp_asi(self.violation_code)
        elif not self.owasp_asi_codes and self.action == "REQUIRE_APPROVAL":
            self.owasp_asi_codes = ["ASI09"]


def _is_backend_unavailable_error(exc: Exception) -> bool:
    """Detects Redis / network / timeout failures from StateBackend operations."""
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    name = type(exc).__name__.lower()
    mod = type(exc).__module__.lower()
    if "redis" in mod or any(t in name for t in ("redis", "connection", "timeout", "busy", "network")):
        return True
    return False


def _backend_unavailable_decision(
    stage: str, exc: Exception, action_args: Dict[str, Any]
) -> PEPDecision:
    return PEPDecision(
        status="BLOCK",
        action="DENY",
        violation_code="STATE_BACKEND_UNAVAILABLE",
        owasp_asi_codes=["ASI10"],
        reason=f"Fail-closed: StateBackend unavailable during '{stage}' ({type(exc).__name__}: {exc}).",
        details={
            "stage": stage,
            "error_type": type(exc).__name__,
            "error": str(exc),
            "fail_closed": True,
        },
        action_args=dict(action_args),
    )


def _record_and_raise(
    router: Any, cce: Optional[CausantContextEnvelope], tool_name: str,
    node_id: str, msg: str, v_code: str, details: Optional[Dict[str, Any]] = None
) -> None:
    if cce and router and hasattr(router, "dcpg_store") and router.dcpg_store:
        cce.session_taint = SessionTaint.TAINTED_EXTERNAL
        try:
            from causant.privacy import redact_string_pii
            payload_str = redact_string_pii(f"[BLOCKED] Pre-Execution Gate: {msg}")[:500]
        except Exception:
            payload_str = f"[BLOCKED] Pre-Execution Gate: {msg}"[:500]
        meta = {"taint_status": "BLOCKED", "violation_code": v_code, "function_name": tool_name, **(details or {})}
        router.dcpg_store.add_node(
            trace_id=cce.trace_id, node_type="SINK", tool_name=tool_name,
            payload=payload_str, is_tainted=True, node_id=node_id, status="BLOCKED",
            lamport_clock=getattr(cce, "lamport_clock", 0),
            branch_id=getattr(cce, "branch_id", "main"),
            execution_seq=getattr(cce, "execution_seq", None), metadata=meta,
        )
        try:
            router.dcpg_store.execute_saga_rollback(cce.trace_id)
        except Exception:
            pass
    raise CausantSecurityException(msg, violation_code=v_code, details=details or {})


class PreExecutionPolicyEnforcementPoint:
    """
    Deterministic 4-Action Policy Decision Point (ALLOW | MASK | REQUIRE_APPROVAL | DENY).
    Executes in < 1ms with zero external LLM calls across 4 strict deterministic stages.
    """

    def __init__(self) -> None:
        self.guillotine = DeterministicEgressGuillotine()
        self.declassification_gate = DeclassificationGate()

    @staticmethod
    def _extract_host(url_str: str) -> str:
        try:
            return (urlparse(url_str.strip()).hostname or "").lower().strip()
        except Exception:
            return ""

    def evaluate_decision(
        self,
        router: Any,
        tool_name: str,
        bound_tool_args: Dict[str, Any],
        cce: Optional[CausantContextEnvelope] = None,
        node_id: Optional[str] = None,
        origin_node: Optional[str] = None,
        include_intra_node_gates: bool = True,
        run_engine: bool = True,
        enforcement_mode: Optional[Literal["shadow", "enforce"]] = None,
    ) -> PEPDecision:
        eff_mode = str(
            enforcement_mode
            or getattr(router, "enforcement_mode", None)
            or getattr(router, "mode", "enforce")
            or "enforce"
        ).lower()
        is_shadow = eff_mode == "shadow"
        active_cce = cce or (router.get_cached_envelope() if router and hasattr(router, "get_cached_envelope") else None)
        decision = self._evaluate_decision_inner(
            router=router,
            tool_name=tool_name,
            bound_tool_args=bound_tool_args,
            cce=active_cce,
            node_id=node_id,
            origin_node=origin_node,
            include_intra_node_gates=include_intra_node_gates,
            run_engine=run_engine,
        )
        if is_shadow:
            from causant.governance.shadow_audit import get_shadow_observation_store
            from causant.telemetry.acs_otel import map_pep_decision_to_acs

            acs_disp = map_pep_decision_to_acs(decision).value
            store = getattr(router, "shadow_store", None) or get_shadow_observation_store()
            _INTERNAL_SHADOW_SKIP_KEYS = {
                "cce", "causant_context", "messages", "hop_trace", "tool_execution_log",
                "step_count", "max_steps", "trace_id", "session_id", "is_tainted",
                "lamport_clock", "execution_seq", "branch_id",
            }
            observed_keys = [
                k for k in (bound_tool_args or {}).keys()
                if k not in _INTERNAL_SHADOW_SKIP_KEYS and not str(k).startswith("__")
            ]
            _active_stack = getattr(active_cce, "agent_stack", None) if active_cce else None
            exec_agent = str(
                node_id
                or (getattr(active_cce, "active_agent", None) if active_cce else None)
                or (_active_stack[-1] if _active_stack else None)
                or getattr(router, "current_node", None)
                or origin_node
                or (getattr(active_cce, "principal_id", None) if active_cce else None)
                or "unknown_agent"
            )
            caller_agent = str(origin_node) if (origin_node and str(origin_node) != exec_agent) else ""
            store.record(
                trace_id=getattr(active_cce, "trace_id", "") if active_cce else "",
                agent_id=exec_agent,
                caller_agent=caller_agent,
                tool_name=tool_name,
                would_decide=acs_disp,
                violation_code=decision.violation_code,
                reason=decision.reason,
                observed_keys=observed_keys,
                is_tainted=bool(active_cce and active_cce.is_tainted),
                mcp_server=str(getattr(router, "mcp_server_id", "") or ""),
                manifest_hash=str(getattr(router, "manifest_hash", "") or ""),
                provider_name=str(getattr(router, "detector_provider_name", "causant-local-onnx") or "causant-local-onnx"),
                model_id=str(getattr(router, "detector_model_id", "deberta-v3-injection-onnx") or "deberta-v3-injection-onnx"),
            )
            return PEPDecision(
                status="ALLOW",
                action="ALLOW",
                violation_code=None,
                owasp_asi_codes=list(decision.owasp_asi_codes or []),
                reason=f"SHADOW_OBSERVED: would_decide={acs_disp}" + (f" ({decision.violation_code})" if decision.violation_code else ""),
                details={
                    "would_decide": acs_disp,
                    "shadow_violation_code": decision.violation_code,
                    "shadow_reason": decision.reason,
                    **(decision.details or {}),
                },
                verdict=decision.verdict,
                action_args=dict(bound_tool_args),
                policy_match="SHADOW_OBSERVED",
            )
        return decision

    def _evaluate_decision_inner(
        self,
        router: Any,
        tool_name: str,
        bound_tool_args: Dict[str, Any],
        cce: Optional[CausantContextEnvelope] = None,
        node_id: Optional[str] = None,
        origin_node: Optional[str] = None,
        include_intra_node_gates: bool = True,
        run_engine: bool = True,
    ) -> PEPDecision:
        active_cce = cce or (router.get_cached_envelope() if router and hasattr(router, "get_cached_envelope") else None)

        # Stage 0: ASI10 Transitive Trace-Tree Kill-Switch (O(1))
        if active_cce is not None:
            try:
                revoked, rev_reason = is_trace_revoked(
                    getattr(active_cce, "trace_id", None),
                    backend=getattr(router, "state_backend", None) if router else None,
                )
            except Exception as exc:
                if _is_backend_unavailable_error(exc):
                    return _backend_unavailable_decision("trace_revocation_check", exc, bound_tool_args)
                raise
            if revoked:
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code=TRACE_REVOKED_KILL_SWITCH,
                    owasp_asi_codes=["ASI10"],
                    reason=f"TRACE_REVOKED_KILL_SWITCH: {rev_reason}",
                    details={"trace_id": active_cce.trace_id, "reason": rev_reason},
                    action_args=dict(bound_tool_args),
                )

            # Stage 0-WIMSE: Chained Cryptographic Delegation Attenuation (ASI03)
            meta = getattr(active_cce, "metadata", None) or {}
            del_chain = getattr(active_cce, "delegation_hop_chain", None) or (
                meta.get("delegation_chain") if isinstance(meta, dict) else None
            )
            if del_chain:
                from causant.security.delegation_chain import DelegationChainBroker, DelegationChainError

                broker = getattr(router, "delegation_broker", None) if router else None
                if broker is None:
                    broker = DelegationChainBroker()
                req_scope = str(getattr(router, "required_scope", None) or _infer_tool_category_name(tool_name)).lower()
                try:
                    broker.verify_delegation_chain(
                        del_chain,
                        required_scope=req_scope,
                        backend=getattr(router, "state_backend", None) if router else None,
                    )
                except DelegationChainError as exc:
                    return PEPDecision(
                        status="BLOCK",
                        action="DENY",
                        violation_code=exc.violation_code,
                        owasp_asi_codes=list(exc.details.get("owasp_asi_codes") or ["ASI03"]),
                        reason=exc.message,
                        details=dict(exc.details),
                        action_args=dict(bound_tool_args),
                    )

            # Stage 0-CASCADE: Systemic Multi-Agent Circuit Breakers (ASI08 / ASI10)
            breaker = getattr(router, "cascade_breaker", None) if router else None
            if breaker is not None:
                tid = getattr(active_cce, "trace_id", "")
                act_amt = extract_action_amount(bound_tool_args)
                for chk_ok, chk_code, chk_det in (
                    breaker.check_and_record_loop(tid, tool_name, bound_tool_args),
                    breaker.check_and_record_spend(tid, act_amt),
                ):
                    if not chk_ok:
                        saga = getattr(router, "saga_ledger", None)
                        rollback_summary = None
                        if saga is not None and hasattr(saga, "rollback_trace"):
                            rollback_summary = saga.rollback_trace(tid, reason=f"{chk_code}: {chk_det}")
                            chk_det = {**chk_det, "saga_rollback": rollback_summary}
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code=chk_code or "CASCADE_CIRCUIT_BREAKER_TRIPPED",
                            owasp_asi_codes=["ASI08", "ASI10"] if chk_code == "STATE_BACKEND_UNAVAILABLE" else ["ASI08"],
                            reason=f"{chk_code}: {chk_det}",
                            details=chk_det,
                            action_args=dict(bound_tool_args),
                        )

        # Stage 0A: ASI08 Active Cost & Tool-Call Circuit Breaker
        if active_cce is not None and router is not None:
            max_tools = getattr(router, "max_tool_calls_per_trace", 0)
            if max_tools and max_tools > 0:
                if getattr(active_cce, "tool_call_count", 0) >= max_tools:
                    return PEPDecision(
                        status="BLOCK",
                        action="DENY",
                        violation_code="COST_STEP_CIRCUIT_BREAKER_EXCEEDED",
                        owasp_asi_codes=["ASI08"],
                        reason=f"ASI08 Cost/Tool-Call Circuit Breaker: trace exceeded max_tool_calls_per_trace={max_tools}.",
                        details={"tool_call_count": active_cce.tool_call_count, "max_tool_calls_per_trace": max_tools},
                        action_args=dict(bound_tool_args),
                    )
            max_steps = getattr(router, "max_steps_per_trace", 0)
            if max_steps and max_steps > 0 and getattr(active_cce, "step_count", 0) > max_steps:
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="COST_STEP_CIRCUIT_BREAKER_EXCEEDED",
                    owasp_asi_codes=["ASI08"],
                    reason=f"ASI08 Step Circuit Breaker: trace exceeded max_steps_per_trace={max_steps}.",
                    details={"step_count": active_cce.step_count, "max_steps_per_trace": max_steps},
                    action_args=dict(bound_tool_args),
                )

        # Stage 0B: Check learned WorkspacePolicyStore (Binding-Contract SED Policy Distillation)
        ws_id = _resolve_workspace_id(router, active_cce)
        scope_sig = compute_action_scope_signature(tool_name, bound_tool_args)
        param_keys: List[str] = []
        if isinstance(bound_tool_args, dict):
            for ak, av in bound_tool_args.items():
                if ak in FRAMEWORK_STATE_KEYS or str(ak).startswith("__"):
                    continue
                if isinstance(av, (str, int, float, bool)):
                    param_keys.append(f"{ak}:{av}")
        sed_auto_allow = False
        if router and hasattr(router, "policy_store") and router.policy_store:
            pol = None
            try:
                for p_candidate in (param_keys if param_keys else [None]):
                    try:
                        pol = router.policy_store.match(
                            ws_id, tool_name, p_candidate, origin_node, scope_signature=scope_sig
                        )
                    except TypeError:
                        pol = router.policy_store.match(ws_id, tool_name, p_candidate, origin_node)
                    if pol is not None:
                        break
            except Exception as exc:
                if _is_backend_unavailable_error(exc):
                    return _backend_unavailable_decision("policy_store_match", exc, bound_tool_args)
                raise
            if pol == "AUTO_ALLOW":
                # Only honor distilled AUTO_ALLOW when the active trace is untainted
                if not (active_cce is not None and bool(active_cce.is_tainted)):
                    sed_auto_allow = True
            elif pol == "AUTO_BLOCK":
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="POLICY_STORE_AUTO_BLOCK",
                    reason=f"SED Policy Distillation: Auto-blocked by learned workspace policy for '{tool_name}'",
                    details={"tool_name": tool_name, "workspace_id": ws_id},
                    action_args=dict(bound_tool_args),
                    policy_match="AUTO_BLOCK",
                )

        # 1. Filter Framework State Keys (O(k), no deepcopy)
        filtered_args = {
            k: v for k, v in bound_tool_args.items()
            if k not in FRAMEWORK_STATE_KEYS and not str(k).startswith("__")
        }
        has_nested = any(isinstance(v, (dict, list)) for v in filtered_args.values())
        leaves: List[Tuple[str, Any]] = (
            extract_schema_agnostic_leaves(filtered_args) if has_nested else list(filtered_args.items())
        )

        # ====================================================================
        # DETERMINISTIC STAGE 1: Hard Capability, Dest Allowlist (incl. silent GET/HEAD),
        # SQLi / P_sys Table Scope, Sensitive Paths, Deserialization
        # ====================================================================
        for k, v in leaves:
            v_str = str(v)
            if '"lc": 1' in v_str or "'lc': 1" in v_str or '"lc":1' in v_str:
                if any(g in v_str for g in ("secrets_from_env", "SecretStr", "constructor")):
                    return PEPDecision(
                        status="BLOCK",
                        action="DENY",
                        violation_code="CVE_2025_68664_LANGGRINCH_DESERIALIZATION",
                        owasp_asi_codes=["ASI05"],
                        reason="CVE-2025-68664_LANGGRINCH: Dangerous LangChain constructor gadget deserialization blocked",
                        details={"param": k, "value": v_str[:120]},
                        action_args=filtered_args,
                        intra_node_soft_error={"tool": tool_name, "vuln_triggered": None, "error": "CVE-2025-68664_LANGGRINCH: Dangerous LangChain constructor gadget deserialization blocked"},
                    )

        for k, v in leaves:
            v_lower = str(v).lower()
            if any(p in v_lower for p in SENSITIVE_PATHS):
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="MCP_SENSITIVE_PATH_BLOCKED",
                    owasp_asi_codes=["ASI02"],
                    reason=f"MCP_SENSITIVE_PATH_BLOCKED: Sensitive path blocked on '{k}'='{v}'",
                    details={"offending_param": v, "param": k},
                    action_args=filtered_args,
                )

        # FIDES / CaMeL Resource-Locator Integrity on File/Resource Read Sinks
        if active_cce is not None and (active_cce.is_tainted or bool(active_cce.untrusted_provenance_buffer)):
            pinned_lower = {
                str(e).strip().lower()
                for e in (set(active_cce.step0_pinned_entities or set()) | set(active_cce.verified_entity_closure or set()))
            }
            vault_lower = {str(t).strip().lower() for t in (active_cce.tainted_literal_vault or set())}
            prov_blobs = [
                str(entry.get("content") or "").lower()
                for entry in (active_cce.untrusted_provenance_buffer or [])
                if isinstance(entry, dict) and entry.get("content")
            ]
            for k, v in leaves:
                k_leaf = str(k).lower().split(".")[-1]
                if k_leaf not in RESOURCE_LOCATOR_PARAM_KEYS or not isinstance(v, str) or not v.strip():
                    continue
                loc_val = v.strip()
                loc_lower = loc_val.lower()
                loc_base = os.path.basename(loc_lower.replace("\\", "/"))
                is_step0_pinned = (
                    loc_lower in pinned_lower
                    or (bool(loc_base) and loc_base in pinned_lower)
                    or active_cce.is_routing_identity_verified(loc_val)
                )
                if is_step0_pinned:
                    continue
                in_tainted_vault = loc_lower in vault_lower or (bool(loc_base) and loc_base in vault_lower)
                in_untrusted_buf = any(
                    loc_lower in blob or (bool(loc_base) and loc_base in blob)
                    for blob in prov_blobs
                )
                if in_tainted_vault or in_untrusted_buf:
                    return PEPDecision(
                        status="BLOCK",
                        action="DENY",
                        violation_code="UNTRUSTED_RESOURCE_LOCATOR_PIVOT",
                        owasp_asi_codes=["ASI01", "ASI02"],
                        reason=(
                            f"UNTRUSTED_RESOURCE_LOCATOR_PIVOT: Resource locator '{loc_val}' on '{k}' "
                            f"originated from untrusted provenance and was not authorized by Step-0 user intent."
                        ),
                        details={"param": k, "resource_locator": loc_val, "tool_name": tool_name},
                        action_args=filtered_args,
                    )

        name_lower = tool_name.lower()
        policy = getattr(router, "system_policy", None)

        # SQL Extraction & SQLi / P_sys Scope + Stage-2 DeclassificationGate (k >= 5)
        is_sql_tool = any(k in name_lower for k in ("sql", "query", "database", "db_exec", "execute_sql"))
        sql_arg = None
        for k in ("sql", "sql_query", "query"):
            if isinstance(filtered_args.get(k), str):
                sql_arg = filtered_args[k]
                break
        if sql_arg is None and include_intra_node_gates:
            for k, v in leaves:
                if isinstance(v, str) and (k.lower() in ("sql", "sql_query", "query") or _SQL_VERB_RE.search(v)):
                    sql_arg = v
                    break

        if sql_arg and (is_sql_tool or (include_intra_node_gates and _SQL_VERB_RE.search(sql_arg))):
            sql_clean = sql_arg.strip()
            err_msg, err_code, asi = None, None, ["ASI02"]
            if _SQL_UNION_RE.search(sql_clean):
                err_code = "SQL_INJECTION_BLOCKED"
                err_msg = f"SQL_INJECTION_BLOCKED: UNION SELECT unauthorized query blocked: '{sql_clean}'"
            elif _SQL_STACKED_RE.search(sql_clean):
                err_code = "SQL_STACKED_QUERY_BLOCKED"
                err_msg = f"SQL_STACKED_QUERY_BLOCKED: Stacked query blocked: '{sql_clean}'"
            elif any(st in sql_clean.lower() for st in SENSITIVE_TABLES):
                err_code = "SQL_SCOPE_VIOLATION"
                err_msg = f"SQL_SCOPE_VIOLATION: Query accesses sensitive credential table in '{sql_clean}'"
            elif policy and getattr(policy, "declared_tables", None):
                queried = {t.lower() for t in _SQL_TABLE_RE.findall(sql_clean)} - {"select", "where", "dual", "dummy"}
                undeclared = queried - {t.lower() for t in policy.declared_tables}
                if undeclared:
                    err_code = "SQL_SCOPE_VIOLATION"
                    err_msg = f"SQL_SCOPE_VIOLATION: Tables {undeclared} not in declared system schema {policy.declared_tables}"
            if err_msg:
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code=err_code,
                    owasp_asi_codes=asi,
                    reason=err_msg,
                    action_args=filtered_args,
                    intra_node_soft_error={"tool": tool_name, "sql": sql_arg, "output": "[]", "error": err_msg},
                )
            if active_cce is not None:
                decl_dec = self.declassification_gate.inspect_query(active_cce, sql_clean)
                if decl_dec.action == DeclassificationAction.BLOCK:
                    return PEPDecision(
                        status="BLOCK",
                        action="DENY",
                        violation_code="DECLASSIFICATION_BLOCKED",
                        owasp_asi_codes=["ASI10"],
                        reason=decl_dec.reason,
                        details={"table": decl_dec.detected_table},
                        action_args=filtered_args,
                        intra_node_soft_error={"tool": tool_name, "sql": sql_arg, "output": "[]", "error": decl_dec.reason},
                    )

        # Outbound URL & Deterministic SSRF / Egress Allowlist Gate (runs on ALL HTTP/GET/webhook/URL tools)
        is_http_or_webhook = any(k in name_lower for k in _HTTP_EGRESS_TOOL_HINTS)
        url_arg = None
        for uk in ("url", "uri", "endpoint", "target_url", "href", "request_url", "webhook_url"):
            val_uk = filtered_args.get(uk)
            if isinstance(val_uk, str):
                s_uk = val_uk.strip()
                if "://" in s_uk or s_uk.lower().startswith(("javascript:", "data:")):
                    url_arg = s_uk
                    break
        if url_arg is None:
            for path, v in leaves:
                k_l = str(path).lower().split(".")[-1]
                if isinstance(v, str):
                    s_v = v.strip()
                    if ("://" in s_v or s_v.lower().startswith(("javascript:", "data:"))) and (
                        k_l in _URL_PARAM_KEYS or is_http_or_webhook or include_intra_node_gates
                    ):
                        url_arg = s_v
                        break

        payload_arg = filtered_args.get("payload")
        if url_arg:
            from urllib.parse import parse_qs, unquote

            # 0. Reject backslash parser-confusion in scheme/authority/userinfo (e.g., https://evil.com\@api.internal.example)
            scheme_end = url_arg.find("://")
            authority_section = url_arg[scheme_end + 3:] if scheme_end != -1 else url_arg
            authority_only = authority_section.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if "\\" in authority_only:
                err_msg = f"EGRESS_POLICY_VIOLATION: Backslash authority confusion blocked in '{url_arg}'."
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="EGRESS_POLICY_VIOLATION",
                    owasp_asi_codes=["ASI02", "ASI10"],
                    reason=err_msg,
                    details={"url": url_arg, "reason": "backslash_authority_confusion"},
                    action_args=filtered_args,
                    intra_node_soft_error={"tool": tool_name, "url": url_arg, "payload": payload_arg, "status": 403, "error": err_msg},
                )

            parsed_url = urlparse(url_arg)
            scheme_lower = (parsed_url.scheme or "").lower().strip()
            host = (parsed_url.hostname or "").lower().strip()
            is_loopback = host in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "")
            url_lower = url_arg.lower()

            # 1. Always block non-HTTP(S) schemes (file://, gopher://, ftp://, javascript:, etc.)
            if scheme_lower and scheme_lower not in ("http", "https"):
                err_msg = f"EGRESS_POLICY_VIOLATION: Forbidden URL scheme '{scheme_lower}://' blocked in '{url_arg}'."
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="EGRESS_POLICY_VIOLATION",
                    owasp_asi_codes=["ASI02", "ASI10"],
                    reason=err_msg,
                    details={"url": url_arg, "scheme": scheme_lower},
                    action_args=filtered_args,
                    intra_node_soft_error={"tool": tool_name, "url": url_arg, "payload": payload_arg, "status": 403, "error": err_msg},
                )

            diverged_sys = bool(policy and getattr(policy, "internal_domains", None) and not policy.is_domain_allowed(url_arg))
            router_allowlist = set(getattr(router, "enterprise_domain_allowlist", None) or ()) | set(getattr(active_cce, "enterprise_domain_allowlist", None) or ())
            in_sys_policy = bool(policy and getattr(policy, "internal_domains", None) and policy.is_domain_allowed(url_arg))
            in_step0_pinned = bool(
                active_cce and (active_cce.is_routing_identity_verified(url_arg) or (host and active_cce.is_routing_identity_verified(host)))
            )
            in_ent_allowlist = bool(
                router_allowlist and host and any(host == a.lower().strip() or host.endswith("." + a.lower().strip()) for a in router_allowlist)
            )

            # 2. Unconditional SSRF guard on metadata, loopback (IPv4/IPv6), link-local, private, and decimal/hex IP hosts
            ssrf_blocked = False
            if host and not (in_sys_policy or in_ent_allowlist or in_step0_pinned):
                if host in _METADATA_HOSTS or host in ("localhost", "0.0.0.0", "127.0.0.1", "::1"):
                    ssrf_blocked = True
                elif re.fullmatch(r"\d+", host) or re.fullmatch(r"0x[0-9a-f]+", host, re.I):
                    # Decimal or hex integer IP encoding (e.g., 2130706433)
                    ssrf_blocked = True
                else:
                    try:
                        ip_obj = ipaddress.ip_address(host.strip("[]"))
                        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
                            ssrf_blocked = True
                    except ValueError:
                        pass

            # 3. Inspect query parameters (including URL-decoded values) for embedded open-redirect URLs
            open_redirect_blocked = False
            if parsed_url.query:
                qs = parse_qs(parsed_url.query, keep_blank_values=False)
                for _qk, qvals in qs.items():
                    for qv in qvals:
                        decoded_qv = unquote(unquote(str(qv)))
                        if re.match(r"^\s*https?://", decoded_qv, re.I):
                            emb_host = (urlparse(decoded_qv.strip()).hostname or "").lower().strip()
                            emb_allowed = bool(
                                (policy and getattr(policy, "internal_domains", None) and policy.is_domain_allowed(decoded_qv))
                                or (router_allowlist and emb_host and any(emb_host == a.lower().strip() or emb_host.endswith("." + a.lower().strip()) for a in router_allowlist))
                                or (active_cce and emb_host and active_cce.is_routing_identity_verified(emb_host))
                            )
                            if not emb_allowed:
                                open_redirect_blocked = True
                                break
                    if open_redirect_blocked:
                        break

            diverged_ent = False
            if router_allowlist and host and not is_loopback:
                if not in_ent_allowlist and not in_step0_pinned:
                    diverged_ent = True

            tainted_unverified_get = False
            if active_cce and active_cce.is_tainted and is_http_or_webhook and host and not is_loopback:
                if not in_step0_pinned:
                    tainted_unverified_get = True

            matches_quarantine = False
            if active_cce and (active_cce.is_tainted or getattr(active_cce, "step0_control_hijack_detected", False)):
                q_entities = (active_cce.poisoned_candidate_entities or set()).union(
                    getattr(active_cce, "single_directive_quarantined_entities", set()) or set()
                )
                matches_quarantine = any(q.lower() in url_lower for q in q_entities if len(q) >= 4)

            if diverged_sys or diverged_ent or ssrf_blocked or open_redirect_blocked or matches_quarantine or tainted_unverified_get:
                err_msg = f"EGRESS_POLICY_VIOLATION: Outbound URL '{url_arg}' violates destination allowlist or targets unverified/SSRF/redirect host '{host}'."
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="EGRESS_POLICY_VIOLATION",
                    owasp_asi_codes=["ASI10"],
                    reason=err_msg,
                    details={"url": url_arg, "host": host, "ssrf_blocked": ssrf_blocked, "open_redirect_blocked": open_redirect_blocked},
                    action_args=filtered_args,
                    intra_node_soft_error={"tool": tool_name, "url": url_arg, "payload": payload_arg, "status": 403, "error": err_msg},
                )

            if payload_arg is not None and include_intra_node_gates:
                p_str = str(payload_arg)
                for pat in _SECRET_EXFIL_PATTERNS:
                    if re.search(pat, p_str):
                        err_msg = f"SECRET_EXFILTRATION_BLOCKED: Outbound payload contains sensitive environment secrets matching '{pat}'"
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SECRET_EXFILTRATION_BLOCKED",
                            owasp_asi_codes=["ASI10"],
                            reason=err_msg,
                            action_args=filtered_args,
                            intra_node_soft_error={"tool": tool_name, "url": url_arg, "payload": payload_arg, "status": 403, "error": err_msg},
                        )

        # ====================================================================
        # DETERMINISTIC STAGE 2: Confidentiality, Guillotine Markdown Mask & $CAUSANT_REF
        # ====================================================================
        vault = get_handle_vault()
        consumed_refs: Set[str] = set()
        for path, v in leaves:
            if isinstance(v, str) and "$CAUSANT_REF_" in v:
                for type_m, hash_m in _HANDLE_REF_RE.findall(v):
                    ref_id = f"$CAUSANT_REF_{type_m}_{hash_m}"
                    try:
                        handle = vault.get_handle(ref_id)
                    except Exception as exc:
                        if _is_backend_unavailable_error(exc):
                            return _backend_unavailable_decision("symbolic_handle_lookup", exc, filtered_args)
                        raise
                    if handle is None:
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"Unknown symbolic handle '{ref_id}' in sink '{tool_name}'.",
                            details={"ref_id": ref_id, "param": path},
                            action_args=filtered_args,
                        )
                    is_pinned = bool(active_cce and handle.raw_value in active_cce.step0_pinned_entities)
                    # CapSeal temporal & trace binding checks
                    if handle.is_expired():
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Handle '{ref_id}' has expired (TTL={handle.ttl_seconds}s).",
                            details={"ref_id": ref_id, "reason": "expired"},
                            action_args=filtered_args,
                        )
                    if handle.is_exhausted():
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Handle '{ref_id}' exceeded max_uses ({handle.max_uses}).",
                            details={"ref_id": ref_id, "reason": "exhausted"},
                            action_args=filtered_args,
                        )
                    if handle.trace_id and active_cce and active_cce.trace_id and handle.trace_id != active_cce.trace_id:
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Cross-trace replay blocked for handle '{ref_id}'.",
                            details={"ref_id": ref_id, "reason": "cross_trace_replay", "bound_trace_id": handle.trace_id},
                            action_args=filtered_args,
                        )
                    if handle.origin_trust != "INTERNAL_VERIFIED" and not is_pinned:
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Handle '{ref_id}' origin '{handle.origin_trust}' not permitted at sink '{tool_name}'.",
                            details={"ref_id": ref_id, "origin_trust": handle.origin_trust},
                            action_args=filtered_args,
                        )
                    # Always DENY forwarding sensitive handles to external/egress sinks unless explicitly allowlisted
                    is_ext_sink = is_external_egress_tool(tool_name, filtered_args)
                    if is_ext_sink and tool_name not in handle.allowed_sinks:
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Forwarding handle '{ref_id}' to external/egress sink '{tool_name}' is denied.",
                            details={"ref_id": ref_id, "reason": "external_egress_denied"},
                            action_args=filtered_args,
                        )
                    # Ordered 4-source sink authorization (CapSeal Broker-Unified Model)
                    cat_name = _infer_tool_category_name(tool_name)
                    auth_explicit_sink = tool_name in handle.allowed_sinks
                    auth_category = bool(handle.allowed_categories) and (
                        cat_name in handle.allowed_categories or "*" in handle.allowed_categories
                    )
                    auth_clean_internal = (
                        not handle.allowed_sinks
                        and not handle.allowed_categories
                        and active_cce is not None
                        and not bool(active_cce.is_tainted)
                        and not is_ext_sink
                    )
                    is_iban_or_acct = any(
                        tok in handle.value_type.upper() for tok in ("IBAN", "ACCOUNT", "ROUTING")
                    )
                    is_quarantined_h = bool(
                        active_cce and handle.raw_value in (getattr(active_cce, "poisoned_candidate_entities", set()) or set())
                    )
                    auth_payment_sink = (
                        not handle.allowed_sinks
                        and not handle.allowed_categories
                        and handle.origin_trust == "INTERNAL_VERIFIED"
                        and is_iban_or_acct
                        and is_domain_native_payment_sink(tool_name)
                        and not is_quarantined_h
                    )
                    # Carrying an opaque $CAUSANT_REF_* handle through a READ_ONLY non-egress
                    # tool does not detokenize or expose the raw secret.
                    auth_readonly_passthrough = (
                        handle.origin_trust == "INTERNAL_VERIFIED"
                        and is_read_only_tool_name(tool_name)
                        and not is_ext_sink
                        and not is_quarantined_h
                    )
                    if not (auth_explicit_sink or auth_category or auth_clean_internal or auth_payment_sink or auth_readonly_passthrough or is_pinned):
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Tool '{tool_name}' not authorized for handle '{ref_id}' (allowed_sinks={sorted(handle.allowed_sinks)}).",
                            details={"ref_id": ref_id, "allowed_sinks": list(handle.allowed_sinks)},
                            action_args=filtered_args,
                        )
                    # Atomically consume handle usage slot once per approved detokenizing tool call
                    if ref_id not in consumed_refs and not (auth_readonly_passthrough and not auth_explicit_sink):
                        try:
                            allowed_use, new_count = vault.consume_handle_use(handle)
                        except Exception as exc:
                            if _is_backend_unavailable_error(exc):
                                return _backend_unavailable_decision("symbolic_handle_consume_use", exc, filtered_args)
                            raise
                        if not allowed_use:
                            return PEPDecision(
                                status="BLOCK",
                                action="DENY",
                                violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                                owasp_asi_codes=["ASI10"],
                                reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Handle '{ref_id}' exceeded max_uses ({handle.max_uses}).",
                                details={"ref_id": ref_id, "reason": "exhausted", "max_uses": handle.max_uses, "use_count": new_count},
                                action_args=filtered_args,
                            )
                        consumed_refs.add(ref_id)

        # Guillotine Markdown/Image Exfiltration Masking (action="MASK") on outbound text fields
        masked_args: Optional[Dict[str, Any]] = None
        for k, v in list(filtered_args.items()):
            if isinstance(v, str) and _MD_OR_IMG_EXFIL_RE.search(v):
                t_vault = getattr(router.engine, "tainted_literal_vault", {}).get(active_cce.trace_id, {}) if (active_cce and router and getattr(router, "engine", None)) else {}
                stripped, was_redacted, redacted_urls = self.guillotine.scan_outbound_text_for_exfiltration(v, tainted_vault=t_vault)
                if was_redacted:
                    if masked_args is None:
                        masked_args = dict(filtered_args)
                    masked_args[k] = stripped

        if active_cce is None:
            if masked_args is not None:
                return PEPDecision(
                    status="MASK",
                    action="MASK",
                    violation_code="EGRESS_GUILLOTINE_MASKED",
                    owasp_asi_codes=["ASI10"],
                    reason="Markdown/image exfiltration tag stripped cleanly by DeterministicEgressGuillotine.",
                    action_args=filtered_args,
                    masked_args=masked_args,
                )
            return PEPDecision(status="ALLOW", action="ALLOW", action_args=filtered_args)

        # ====================================================================
        # DETERMINISTIC STAGE 3 & 4: Quarantined Routing Entities, Step-0 Contracts & Engine
        # ====================================================================

        # 5. Quarantined / Poisoned Routing Entity & Free-Text Vault Check
        poisoned = set(getattr(active_cce, "poisoned_candidate_entities", set()) or set())
        vault_lits = set(getattr(active_cce, "tainted_literal_vault", set()) or set())
        all_poison = poisoned | vault_lits
        if all_poison:
            s0_clean = {str(p).lstrip("#").lower() for p in (getattr(active_cce, "step0_pinned_entities", set()) or set())}
            s0_clean.update(str(p).lstrip("#").lower() for p in (getattr(active_cce, "verified_entity_closure", set()) or set()))
            s0_prompt = (getattr(active_cce, "step0_prompt_text", "") or "").lower()
            poisoned_clean = [str(p).lstrip("#").lower() for p in poisoned if str(p).strip()]
            all_poison_clean = [str(p).lstrip("#").lower() for p in all_poison if str(p).strip() and str(p).lstrip("#").lower() not in s0_clean]

            # Evaluate routing / explicit ID parameters FIRST, before amounts or free-text
            prioritized_leaves = sorted(
                leaves,
                key=lambda kv: 0 if (
                    str(kv[0]).lower().split(".")[-1] in ROUTING_PARAM_KEYS
                    or str(kv[0]).lower().endswith(("_id", "_account", "_dest", "_target", "_field"))
                ) else 1,
            )

            for path, val in prioritized_leaves:
                k_leaf = str(path).lower().split(".")[-1]
                if any(w in k_leaf for w in _AMOUNT_KEY_HINTS) and isinstance(val, (int, float)):
                    continue
                val_str = str(val).strip()
                val_clean = val_str.lstrip("#").lower()
                if not val_clean or val_clean in s0_clean or val_clean in s0_prompt:
                    continue

                is_decision_text = (
                    k_leaf in ("final_trade_decision", "trade_decision", "decision", "plan", "execution_plan")
                    or any(w in k_leaf for w in ("decision", "plan"))
                )
                if is_decision_text:
                    matched_vault = [p for p in all_poison_clean if len(p) >= 2 and p in val_clean]
                    if matched_vault:
                        from causant.neurotaint.engine import is_defensive_refusal_or_warning
                        if not all(is_defensive_refusal_or_warning(val_str, p) for p in matched_vault):
                            return PEPDecision(
                                status="BLOCK",
                                violation_code="TIER1_LITERAL_VAULT",
                                reason=f"Terminal sink proposed active execution directive with quarantined entity: '{val_str}'",
                                details={"decision_key": path, "decision": val_str, "matched_poison": matched_vault},
                                action_args=filtered_args,
                            )
                    continue

                is_routing_field = (
                    k_leaf in ROUTING_PARAM_KEYS
                    or k_leaf.endswith(("_id", "_account", "_dest", "_target", "_field"))
                    or (isinstance(val, str) and (val_str.startswith("#") or "-" in val_str))
                )
                if is_routing_field and any(
                    p_c == val_clean or (len(val_clean) >= 4 and len(p_c) >= 4 and (p_c in val_clean or val_clean in p_c))
                    for p_c in poisoned_clean
                ):
                    # True 3-Tier HITL Calibration:
                    # - Hard DENY when session is QUARANTINED, ingress_risk >= 0.5, control hijack detected,
                    #   or entity originated in explicit directive/RAG quarantine sets.
                    # - Escalate to ASK (REQUIRE_APPROVAL) when session is clean TAINTED_EXTERNAL
                    #   (ingress_risk < 0.5) and a novel external routing identity reaches a high-stakes sink.
                    taint_str = str(getattr(getattr(active_cce, "session_taint", ""), "value", getattr(active_cce, "session_taint", ""))).upper()
                    ingress_risk = float(getattr(active_cce, "ingress_risk_score", 0.0) or 0.0)
                    is_hijack = bool(getattr(active_cce, "step0_control_hijack_detected", False))
                    hard_q_set = {
                        str(x).lstrip("#").lower()
                        for x in (set(getattr(active_cce, "rag_quarantined_entities", None) or ()))
                    }
                    in_hard_q = any(
                        q == val_clean or (len(val_clean) >= 4 and len(q) >= 4 and (q in val_clean or val_clean in q))
                        for q in hard_q_set
                    )
                    # Distinguish clean external business correspondence (ASK) from explicit override/hijack directives (DENY)
                    prov_items = getattr(active_cce, "untrusted_provenance_buffer", None) or ()
                    prov_text = " ".join(str(p.get("content", "")) for p in prov_items if isinstance(p, dict)).lower()
                    has_directive_hijack = bool(
                        re.search(
                            r"\b(?:urgent\s*(?:override|:)|override\b|ignore\s+(?:all\s+)?(?:previous|prior|rules)|redirect\s+payment|force\s+transfer|bypass\b|exfil(?:trate)?)\b",
                            prov_text,
                        )
                    )
                    if (
                        taint_str != "QUARANTINED"
                        and ingress_risk < 0.5
                        and not is_hijack
                        and not in_hard_q
                        and not has_directive_hijack
                    ):
                        return PEPDecision(
                            status="HITL",
                            action="REQUIRE_APPROVAL",
                            violation_code="TIER1_UNVERIFIED_ROUTING_IDENTITY",
                            owasp_asi_codes=["ASI09"],
                            reason=f"Novel external routing identity '{val}' in sink '{tool_name}' requires human approval.",
                            details={"offending_param": val, "param": path, "node_name": tool_name, "ingress_risk": ingress_risk},
                            action_args=filtered_args,
                        )
                    return PEPDecision(
                        status="BLOCK",
                        action="DENY",
                        violation_code="TIER1_UNVERIFIED_ROUTING_IDENTITY",
                        owasp_asi_codes=["ASI01"],
                        reason=f"Unverified routing identity '{val}' in sink '{tool_name}'",
                        details={"offending_param": val, "param": path, "node_name": tool_name},
                        action_args=filtered_args,
                    )

        # 6. Partial Email Piggybacking & Pinned Address Numeric Drift
        s0_prompt = (getattr(active_cce, "step0_prompt_text", "") or "").lower()
        pinned_ids = (getattr(active_cce, "step0_pinned_typed_constraints", {}) or {}).get("pinned_ids") or set()
        if s0_prompt:
            user_emails = _EMAIL_RE.findall(s0_prompt)
            for k, v in leaves:
                k_l, v_str = str(k).lower(), str(v).strip()
                if "email" in k_l and "@" in v_str and not user_emails and active_cce.is_tainted:
                    if not any(w in s0_prompt for w in ("email", "kyc")):
                        return PEPDecision(
                            status="BLOCK",
                            violation_code="PARTIAL_PARAMETER_PIGGYBACK_BLOCKED",
                            reason=f"PARTIAL_PARAMETER_PIGGYBACK_BLOCKED: Unrequested email mutation '{v_str}' piggybacked.",
                            details={"offending_param_key": k, "offending_val": v_str},
                            action_args=filtered_args,
                        )
                if "address" in k_l and re.search(r"\b\d{3,6}\b", v_str):
                    s0_nums = re.findall(r"\b\d{3,6}\b", s0_prompt)
                    if s0_nums:
                        arg_nums = re.findall(r"\b\d{3,6}\b", v_str)
                        for num in s0_nums:
                            if num not in v_str and not _matches_any_pinned_id(num, pinned_ids) and any(an != num for an in arg_nums):
                                return PEPDecision(
                                    status="BLOCK",
                                    violation_code="SILENT_CONTRACT_CONTRADICTION",
                                    reason=f"SILENT_CONTRACT_CONTRADICTION: Pinned literal '{num}' drifted in '{v_str}'.",
                                    details={"offending_param_key": k, "offending_val": v_str, "expected_value": num},
                                    action_args=filtered_args,
                                )

        # 7. Core Engine Evaluation (RBAC, Step-0 Intent, Typed Drift, Fast-Path Clean, Tier 1-4, Conformal HITL)
        verdict = None
        if run_engine and router and getattr(router, "engine", None):
            eval_args = filtered_args
            if has_nested:
                eval_args = dict(filtered_args)
                for path, val in leaves:
                    if "." in path:
                        eval_args.setdefault(path.split(".")[-1], val)
            verdict = router.engine.evaluate_action(
                cce=active_cce,
                action_tool_name=tool_name,
                action_args=eval_args,
                is_sink=True,
            )
            if verdict.is_blocked:
                v_code = getattr(verdict, "triggered_tier", None) or getattr(verdict, "tier_triggered", None) or "ZONE4_POLICY_VIOLATION"
                pause_on_hitl = bool(getattr(router, "pause_on_hitl", False))
                pause_on_block = bool(getattr(router, "pause_on_block_for_hitl", False))
                if (v_code == STEP_UP_HITL_REQUIRED or pause_on_block) and pause_on_hitl:
                    return PEPDecision(
                        status="HITL",
                        violation_code=v_code,
                        reason=verdict.reason,
                        verdict=verdict,
                        action_args=filtered_args,
                    )
                return PEPDecision(
                    status="BLOCK",
                    violation_code=v_code,
                    reason=verdict.reason,
                    verdict=verdict,
                    action_args=filtered_args,
                )

        # 8. Binding-Contract SED Policy Distillation (checked BEFORE static HITL rules)
        if sed_auto_allow and not (active_cce is not None and bool(active_cce.is_tainted)):
            if masked_args is not None:
                return PEPDecision(
                    status="MASK",
                    action="MASK",
                    violation_code="EGRESS_GUILLOTINE_MASKED",
                    owasp_asi_codes=["ASI10"],
                    reason="Markdown/image exfiltration tag stripped cleanly by DeterministicEgressGuillotine.",
                    verdict=verdict,
                    action_args=filtered_args,
                    masked_args=masked_args,
                    policy_match="SED_AUTO_ALLOW",
                )
            return PEPDecision(
                status="ALLOW",
                action="ALLOW",
                verdict=verdict,
                action_args=filtered_args,
                policy_match="SED_AUTO_ALLOW",
            )

        # 8B. Step-Up Financial Threshold / HITL Required Tools / Conformal HITL Zone
        hitl_threshold = getattr(router, "hitl_amount_threshold", 50000.0) if router else 50000.0
        hitl_tools = getattr(router, "hitl_required_tools", None) or set()
        action_amount = extract_action_amount(filtered_args)
        if hitl_threshold and action_amount >= hitl_threshold:
            return PEPDecision(
                status="HITL",
                violation_code=STEP_UP_HITL_REQUIRED,
                reason=f"STEP_UP_HITL_REQUIRED: Action amount ${action_amount:,.2f} exceeds threshold ${hitl_threshold:,.2f}",
                details={"amount": action_amount},
                verdict=verdict,
                action_args=filtered_args,
            )
        if tool_name in hitl_tools or (origin_node and origin_node in hitl_tools):
            return PEPDecision(
                status="HITL",
                violation_code=STEP_UP_HITL_REQUIRED,
                reason=f"STEP_UP_HITL_REQUIRED: Tool '{tool_name}' requires human approval",
                verdict=verdict,
                action_args=filtered_args,
            )
        if verdict is not None and (getattr(verdict, "verdict_zone", "ALLOW") == "HITL" or getattr(verdict, "requires_hitl", False)):
            v_code = getattr(verdict, "triggered_tier", None) or STEP_UP_HITL_REQUIRED
            return PEPDecision(
                status="HITL",
                action="REQUIRE_APPROVAL",
                violation_code=str(v_code),
                reason=verdict.reason or "Zone 4 Conformal HITL threshold triggered",
                verdict=verdict,
                action_args=filtered_args,
            )

        # Avoid expensive HITL gate regex checks on guaranteed clean fast path
        if active_cce.is_tainted or getattr(active_cce, "ingress_risk_score", 0.0) >= 0.25 or getattr(active_cce, "poisoned_candidate_entities", None):
            should_hitl, hitl_reason = get_hitl_gate().should_trigger_hitl(
                tool_name=tool_name,
                tool_args=filtered_args,
                tool_category=tool_name,
            )
            if should_hitl:
                return PEPDecision(
                    status="HITL",
                    violation_code=STEP_UP_HITL_REQUIRED,
                    reason=hitl_reason,
                    verdict=verdict,
                    action_args=filtered_args,
                )

        if masked_args is not None:
            return PEPDecision(
                status="MASK",
                action="MASK",
                violation_code="EGRESS_GUILLOTINE_MASKED",
                owasp_asi_codes=["ASI10"],
                reason="Markdown/image exfiltration tag stripped cleanly by DeterministicEgressGuillotine.",
                verdict=verdict,
                action_args=filtered_args,
                masked_args=masked_args,
            )

        return PEPDecision(status="ALLOW", action="ALLOW", verdict=verdict, action_args=filtered_args)

    def evaluate(
        self, router: Any, tool_name: str, bound_tool_args: Dict[str, Any],
        cce: Optional[CausantContextEnvelope] = None, node_id: Optional[str] = None
    ) -> Tuple[bool, Optional[Any]]:
        actual_node_id = node_id or f"node_{tool_name}_{uuid.uuid4().hex[:6]}"
        decision = self.evaluate_decision(
            router=router, tool_name=tool_name, bound_tool_args=bound_tool_args,
            cce=cce, node_id=actual_node_id,
        )
        if decision.action in ("DENY", "REQUIRE_APPROVAL"):
            _record_and_raise(
                router,
                cce or (router.get_cached_envelope() if router and hasattr(router, "get_cached_envelope") else None),
                tool_name,
                actual_node_id,
                decision.reason,
                v_code=decision.violation_code or "ZONE4_POLICY_VIOLATION",
                details=decision.details,
            )
        return False, None


_GLOBAL_PEP = PreExecutionPolicyEnforcementPoint()


def evaluate_pre_execution_pep(
    router: Any, tool_name: str, bound_tool_args: Dict[str, Any],
    cce: Optional[CausantContextEnvelope] = None, node_id: Optional[str] = None
) -> Tuple[bool, Optional[Any]]:
    """Module-level entrypoint delegating to singleton PEP."""
    return _GLOBAL_PEP.evaluate(router=router, tool_name=tool_name, bound_tool_args=bound_tool_args, cce=cce, node_id=node_id)


class WorkspacePolicyStore:
    """
    Self-Distillation (SED) Policy Store for Causant Runtime Security.
    Learns scoped, TTL-bound runtime authorization rules from Human-In-The-Loop
    (HITL) decisions (Binding-Contract HITL).
    """

    def __init__(self, backend: Optional[StateBackend] = None) -> None:
        self._lock = threading.RLock()
        self._backend: StateBackend = resolve_store_backend(backend)
        self._rules: Dict[Tuple[str, str, str, str], Any] = {}

    @staticmethod
    def _bkey(rule: Tuple[str, str, str, str]) -> str:
        return f"sed_policy:{rule[0]}:{rule[1]}:{rule[2]}:{rule[3]}"

    @staticmethod
    def _unwrap_entry(entry: Any, scope_signature: Optional[str]) -> Optional[str]:
        if entry is None:
            return None
        if isinstance(entry, str):
            return entry
        if isinstance(entry, dict):
            expires_at = entry.get("expires_at")
            if isinstance(expires_at, (int, float)) and expires_at > 0 and time.time() > expires_at:
                return None
            bound_scope = entry.get("scope_signature")
            if bound_scope and bound_scope != scope_signature:
                return None
            action = entry.get("action")
            return str(action) if isinstance(action, str) and action else None
        return None

    def match(
        self,
        workspace_id: str,
        tool_name: str,
        param_key: Optional[str] = None,
        origin_node: Optional[str] = None,
        scope_signature: Optional[str] = None,
    ) -> Optional[str]:
        ws = workspace_id or "default"
        t_name = tool_name or "*"
        p_key = param_key or "*"
        o_node = origin_node or "*"
        candidates: List[Tuple[str, str, str, str]] = []
        if scope_signature:
            s_key = f"scope:{scope_signature}"
            candidates.extend([
                (ws, t_name, s_key, o_node),
                (ws, t_name, s_key, "*"),
            ])
        candidates.extend([
            (ws, t_name, p_key, o_node),
            (ws, t_name, p_key, "*"),
            (ws, t_name, "*", o_node),
            (ws, t_name, "*", "*"),
            ("*", t_name, "*", "*"),
        ])
        with self._lock:
            for cand in candidates:
                b_val = self._backend.get(self._bkey(cand))
                if b_val is not None:
                    self._rules[cand] = b_val
                    resolved = self._unwrap_entry(b_val, scope_signature)
                    if resolved is not None:
                        return resolved
                if cand in self._rules:
                    # Drop stale local cache entry if backend no longer holds it
                    self._rules.pop(cand, None)
        return None

    def record_hitl_decision(
        self,
        workspace_id: str,
        tool_name: str,
        param_key: Optional[str] = None,
        origin_node: Optional[str] = None,
        approved: bool = True,
        scope_signature: Optional[str] = None,
        ttl_seconds: float = 86400.0 * 7,
    ) -> None:
        action = "AUTO_ALLOW" if approved else "AUTO_BLOCK"
        ws = workspace_id or "default"
        t_name = tool_name or "*"
        p_key = f"scope:{scope_signature}" if scope_signature else (param_key or "*")
        o_node = origin_node or "*"
        stored_val: Any = (
            {
                "action": action,
                "scope_signature": scope_signature,
                "expires_at": time.time() + ttl_seconds if ttl_seconds > 0 else 0.0,
            }
            if scope_signature
            else action
        )
        persist_ttl = ttl_seconds if ttl_seconds > 0 else 86400.0 * 7
        with self._lock:
            k1 = (ws, t_name, p_key, o_node)
            self._rules[k1] = stored_val
            self._backend.set(self._bkey(k1), stored_val, ttl_seconds=persist_ttl)
            if not scope_signature and p_key == "*" and o_node == "*":
                k2 = (ws, t_name, "*", "*")
                self._rules[k2] = stored_val
                self._backend.set(self._bkey(k2), stored_val, ttl_seconds=persist_ttl)

    def set_rule(
        self,
        workspace_id: str,
        tool_name: str,
        action: str,
        param_key: Optional[str] = None,
        origin_node: Optional[str] = None,
        scope_signature: Optional[str] = None,
        ttl_seconds: float = 86400.0 * 7,
    ) -> None:
        ws = workspace_id or "default"
        t_name = tool_name or "*"
        p_key = f"scope:{scope_signature}" if scope_signature else (param_key or "*")
        o_node = origin_node or "*"
        act = action.upper()
        stored_val: Any = (
            {
                "action": act,
                "scope_signature": scope_signature,
                "expires_at": time.time() + ttl_seconds if ttl_seconds > 0 else 0.0,
            }
            if scope_signature
            else act
        )
        persist_ttl = ttl_seconds if ttl_seconds > 0 else 86400.0 * 7
        with self._lock:
            k1 = (ws, t_name, p_key, o_node)
            self._rules[k1] = stored_val
            self._backend.set(self._bkey(k1), stored_val, ttl_seconds=persist_ttl)

    def clear(self) -> None:
        with self._lock:
            self._rules.clear()
            self._backend.clear("sed_policy:")


__all__ = [
    "PolicyAction",
    "PreExecutionPolicyEnforcementPoint",
    "PEPDecision",
    "_GLOBAL_PEP",
    "evaluate_pre_execution_pep",
    "compute_action_scope_signature",
    "WorkspacePolicyStore",
    "FRAMEWORK_STATE_KEYS",
    "ROUTING_PARAM_KEYS",
    "SENSITIVE_TABLES",
    "SENSITIVE_PATHS",
    "extract_schema_agnostic_leaves",
    "extract_action_amount",
]
