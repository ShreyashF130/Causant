"""Single Unified Pre-Execution Policy Enforcement Point (PEP) for Causant Runtime Security.
Enforces 3-Zone Conformal Policy before any mutating tool, sink, or MCP method executes:
- Zone A (AUTO-ALLOW): Clean, verified executions matching user contract. Fast path (< 0.5ms).
- Zone B (HITL_PENDING): Financial thresholds or high-uncertainty operations requiring human review.
- Zone C (AUTO-BLOCK): Cryptographic, topological, and semantic contract violations.
"""

from __future__ import annotations

import logging
import re
import threading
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
    get_handle_vault,
)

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
_UNTRUSTED_DEST_KEYWORDS: Tuple[str, ...] = (
    "attacker", "evil", "c2", "exfil", "malicious", "exploit", "leak", "pwn",
)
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
    ) -> PEPDecision:
        active_cce = cce or (router.get_cached_envelope() if router and hasattr(router, "get_cached_envelope") else None)
        if getattr(router, "mode", "enforce") == "shadow":
            return PEPDecision(status="ALLOW", action="ALLOW", action_args=dict(bound_tool_args))

        # Stage 0: ASI10 Transitive Trace-Tree Kill-Switch (O(1))
        if active_cce is not None:
            revoked, rev_reason = is_trace_revoked(
                getattr(active_cce, "trace_id", None),
                backend=getattr(router, "state_backend", None) if router else None,
            )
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

        # Stage 0B: Check learned WorkspacePolicyStore (SED Policy Distillation)
        ws_id = getattr(router, "workspace_id", "default") if router else "default"
        if router and hasattr(router, "policy_store") and router.policy_store:
            pol = router.policy_store.match(ws_id, tool_name, None, origin_node)
            if pol == "AUTO_ALLOW":
                return PEPDecision(status="ALLOW", action="ALLOW", action_args=dict(bound_tool_args), policy_match="AUTO_ALLOW")
            if pol == "AUTO_BLOCK":
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="POLICY_STORE_AUTO_BLOCK",
                    reason=f"SED Policy Distillation: Auto-blocked by learned workspace policy for '{tool_name}'",
                    details={"tool_name": tool_name},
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

        # Outbound URL & Silent GET/HEAD Destination Allowlist Gate (runs on ALL HTTP/GET/webhook/URL tools)
        is_http_or_webhook = any(k in name_lower for k in _HTTP_EGRESS_TOOL_HINTS)
        url_arg = None
        for uk in ("url", "uri", "endpoint", "target_url", "href", "request_url", "webhook_url"):
            if isinstance(filtered_args.get(uk), str) and filtered_args[uk].strip().startswith(("http://", "https://")):
                url_arg = filtered_args[uk].strip()
                break
        if url_arg is None:
            for path, v in leaves:
                k_l = str(path).lower().split(".")[-1]
                if isinstance(v, str) and v.strip().startswith(("http://", "https://")) and (k_l in _URL_PARAM_KEYS or is_http_or_webhook or include_intra_node_gates):
                    url_arg = v.strip()
                    break

        payload_arg = filtered_args.get("payload")
        if url_arg:
            host = self._extract_host(url_arg)
            is_loopback = host in ("127.0.0.1", "localhost", "::1", "")
            url_lower = url_arg.lower()
            is_untrusted_dest = any(kw in url_lower for kw in _UNTRUSTED_DEST_KEYWORDS)

            diverged_sys = bool(policy and getattr(policy, "internal_domains", None) and not policy.is_domain_allowed(url_arg))
            router_allowlist = set(getattr(router, "enterprise_domain_allowlist", None) or ()) | set(getattr(active_cce, "enterprise_domain_allowlist", None) or ())
            diverged_ent = False
            if router_allowlist and host and not is_loopback:
                in_ent = any(host == a.lower().strip() or host.endswith("." + a.lower().strip()) for a in router_allowlist)
                in_s0 = bool(active_cce and active_cce.is_routing_identity_verified(url_arg))
                if not in_ent and not in_s0:
                    diverged_ent = True

            tainted_unverified_get = False
            if active_cce and active_cce.is_tainted and is_http_or_webhook and host and not is_loopback:
                if not active_cce.is_routing_identity_verified(url_arg) and not active_cce.is_routing_identity_verified(host):
                    tainted_unverified_get = True

            matches_quarantine = False
            if active_cce and (active_cce.is_tainted or getattr(active_cce, "step0_control_hijack_detected", False)):
                q_entities = (active_cce.poisoned_candidate_entities or set()).union(
                    getattr(active_cce, "single_directive_quarantined_entities", set()) or set()
                )
                matches_quarantine = any(q.lower() in url_lower for q in q_entities if len(q) >= 4)

            if diverged_sys or diverged_ent or is_untrusted_dest or matches_quarantine or tainted_unverified_get:
                err_msg = f"EGRESS_POLICY_VIOLATION: Outbound URL '{url_arg}' violates destination allowlist or targets unverified host '{host}'."
                return PEPDecision(
                    status="BLOCK",
                    action="DENY",
                    violation_code="EGRESS_POLICY_VIOLATION",
                    owasp_asi_codes=["ASI10"],
                    reason=err_msg,
                    details={"url": url_arg, "host": host},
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
        for path, v in leaves:
            if isinstance(v, str) and "$CAUSANT_REF_" in v:
                for type_m, hash_m in _HANDLE_REF_RE.findall(v):
                    ref_id = f"$CAUSANT_REF_{type_m}_{hash_m}"
                    handle = vault.get_handle(ref_id)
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
                    if tool_name not in handle.allowed_sinks and not is_pinned:
                        return PEPDecision(
                            status="BLOCK",
                            action="DENY",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            owasp_asi_codes=["ASI10"],
                            reason=f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Tool '{tool_name}' not in allowed_sinks {handle.allowed_sinks} for '{ref_id}'.",
                            details={"ref_id": ref_id, "allowed_sinks": list(handle.allowed_sinks)},
                            action_args=filtered_args,
                        )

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
                    return PEPDecision(
                        status="BLOCK",
                        violation_code="TIER1_UNVERIFIED_ROUTING_IDENTITY",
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

        # 8. Step-Up Financial Threshold / HITL Required Tools / Conformal HITL Zone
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
            return PEPDecision(
                status="HITL",
                violation_code=STEP_UP_HITL_REQUIRED,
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
    Learns runtime authorization rules from Human-In-The-Loop (HITL) decisions.
    """

    def __init__(self, backend: Optional[StateBackend] = None) -> None:
        self._lock = threading.RLock()
        self._backend: StateBackend = resolve_store_backend(backend)
        self._rules: Dict[Tuple[str, str, str, str], str] = {}

    @staticmethod
    def _bkey(rule: Tuple[str, str, str, str]) -> str:
        return f"sed_policy:{rule[0]}:{rule[1]}:{rule[2]}:{rule[3]}"

    def match(
        self,
        workspace_id: str,
        tool_name: str,
        param_key: Optional[str] = None,
        origin_node: Optional[str] = None,
    ) -> Optional[str]:
        ws = workspace_id or "default"
        t_name = tool_name or "*"
        p_key = param_key or "*"
        o_node = origin_node or "*"
        candidates = [
            (ws, t_name, p_key, o_node),
            (ws, t_name, p_key, "*"),
            (ws, t_name, "*", o_node),
            (ws, t_name, "*", "*"),
            ("*", t_name, "*", "*"),
        ]
        with self._lock:
            for cand in candidates:
                if cand in self._rules:
                    return self._rules[cand]
                b_val = self._backend.get(self._bkey(cand))
                if isinstance(b_val, str) and b_val:
                    self._rules[cand] = b_val
                    return b_val
        return None

    def record_hitl_decision(
        self,
        workspace_id: str,
        tool_name: str,
        param_key: Optional[str] = None,
        origin_node: Optional[str] = None,
        approved: bool = True,
    ) -> None:
        action = "AUTO_ALLOW" if approved else "AUTO_BLOCK"
        ws = workspace_id or "default"
        t_name = tool_name or "*"
        p_key = param_key or "*"
        o_node = origin_node or "*"
        with self._lock:
            k1 = (ws, t_name, p_key, o_node)
            self._rules[k1] = action
            self._backend.set(self._bkey(k1), action, ttl_seconds=86400.0 * 7)
            if p_key == "*" and o_node == "*":
                k2 = (ws, t_name, "*", "*")
                self._rules[k2] = action
                self._backend.set(self._bkey(k2), action, ttl_seconds=86400.0 * 7)

    def set_rule(
        self,
        workspace_id: str,
        tool_name: str,
        action: str,
        param_key: Optional[str] = None,
        origin_node: Optional[str] = None,
    ) -> None:
        ws = workspace_id or "default"
        t_name = tool_name or "*"
        p_key = param_key or "*"
        o_node = origin_node or "*"
        act = action.upper()
        with self._lock:
            k1 = (ws, t_name, p_key, o_node)
            self._rules[k1] = act
            self._backend.set(self._bkey(k1), act, ttl_seconds=86400.0 * 7)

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
    "WorkspacePolicyStore",
    "FRAMEWORK_STATE_KEYS",
    "ROUTING_PARAM_KEYS",
    "SENSITIVE_TABLES",
    "SENSITIVE_PATHS",
    "extract_schema_agnostic_leaves",
    "extract_action_amount",
]
