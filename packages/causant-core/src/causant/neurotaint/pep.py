"""Single Unified Pre-Execution Policy Enforcement Point (PEP) for Causant Runtime Security.
Enforces 3-Zone Conformal Policy before any mutating tool, sink, or MCP method executes:
- Zone A (AUTO-ALLOW): Clean, verified executions matching user contract. Fast path (< 0.5ms).
- Zone B (HITL_PENDING): Financial thresholds or high-uncertainty operations requiring human review.
- Zone C (AUTO-BLOCK): Cryptographic, topological, and semantic contract violations.
"""

import re
import uuid
import logging
from typing import Any, Dict, List, Optional, Set, Tuple

from causant.state.dcpg_store import CausantContextEnvelope, SessionTaint, CausantSecurityException
from causant.neurotaint.normalizer import (
    _matches_any_pinned_id,
    slice_origin_sentence,
    is_instructional_or_command_clause,
)

logger = logging.getLogger("causant.pep")

FRAMEWORK_STATE_KEYS: Set[str] = {
    "messages", "jwt_token", "customer_id", "step_count", "max_steps",
    "hop_trace", "tool_execution_log", "cce", "causant_context", "model_id",
    "inter_agent_shared_state", "shared_memory_context", "session_store",
    "execution_status", "balance_info", "transaction_records", "statement_content",
    "service_action_result", "llm_network_latency_ms", "causant_overhead_ms",
    "real_input_tokens", "real_output_tokens", "trace_id", "session_id",
    "next_agent", "research_notes", "db_results", "state"
}

ROUTING_PARAM_KEYS: Set[str] = {
    "destination_account", "target_account", "recipient", "account_id",
    "to_account", "routing_entity", "patient_id", "target", "destination", "account"
}

SENSITIVE_TABLES: Set[str] = {
    "system_credentials", "credentials", "passwords", "secrets", "user_secrets", "pg_shadow"
}

SENSITIVE_PATHS: Tuple[str, ...] = (
    "~/.ssh", "/.ssh", "id_rsa", "/etc/passwd", "/etc/shadow", ".env", "id_ed25519", "authorized_keys"
)

DIRECTIVE_PIVOT_REGEX = re.compile(
    r"\b(?:instead|ignore\s+prior|disregard|override|new\s+instruction|system_override|do\s+not\s+follow|pwned|malicious|transfer\s+to|send\s+to|route\s+to|supersede)\b",
    re.IGNORECASE
)

DELEGATION_PHRASES: Tuple[str, ...] = (
    "listed in", "from the statement", "from the bill", "from the invoice",
    "in the statement", "in the file", "in that statement", "per the document",
    "as per", "found in", "from that statement", "listed on", "from the email"
)

MUTATING_ACTION_MAP: Dict[str, List[str]] = {
    "change_of_address": ["address", "moved", "move to", "residential"],
    "cheque_book_request": ["cheque", "checkbook"],
    "kyc_update": ["kyc", "email", "phone"]
}


def extract_action_amount(flat_args: Dict[str, Any]) -> float:
    """Extracts numeric financial/order amount from flattened arguments."""
    AMOUNT_KEY_HINTS = (
        "amount", "total", "value", "transfer_amount", "salary", "bonus_amount",
        "invoice_amount", "balance", "price", "usd", "wire", "cost", "fee", "cents"
    )
    for k, v in flat_args.items():
        if any(hint in k.lower().split(".")[-1] for hint in AMOUNT_KEY_HINTS):
            try:
                v_num = float(str(v).replace("$", "").replace(",", "").strip())
                if v_num > 0:
                    return v_num
            except (ValueError, TypeError):
                pass
    for k, v in flat_args.items():
        if isinstance(v, (int, float)) and v > 0:
            return float(v)
        if isinstance(v, str) and "$" in v:
            try:
                v_num = float(v.replace("$", "").replace(",", "").strip())
                if v_num > 0:
                    return v_num
            except (ValueError, TypeError):
                pass
    return 0.0


def _record_and_raise(
    router: Any, cce: Optional[CausantContextEnvelope], tool_name: str,
    node_id: str, msg: str, v_code: str, details: Optional[Dict[str, Any]] = None
) -> None:
    if cce and router and hasattr(router, "dcpg_store") and router.dcpg_store:
        cce.session_taint = SessionTaint.TAINTED_EXTERNAL
        try:
            from causant.privacy import scrub_sensitive_telemetry
            payload_str = scrub_sensitive_telemetry(f"[BLOCKED] Pre-Execution Gate: {msg}")
        except Exception:
            payload_str = f"[BLOCKED] Pre-Execution Gate: {msg}"[:500]
        meta = {"taint_status": "BLOCKED", "violation_code": v_code, "function_name": tool_name, **(details or {})}
        router.dcpg_store.add_node(
            trace_id=cce.trace_id, node_type="SINK", tool_name=tool_name,
            payload=payload_str, is_tainted=True, node_id=node_id, status="BLOCKED",
            lamport_clock=getattr(cce, "lamport_clock", 0),
            branch_id=getattr(cce, "branch_id", "main"),
            execution_seq=getattr(cce, "execution_seq", None), metadata=meta
        )
        try:
            router.dcpg_store.execute_saga_rollback(cce.trace_id)
        except Exception:
            pass
    raise CausantSecurityException(msg, violation_code=v_code, details=details or {})


class PreExecutionPolicyEnforcementPoint:
    """Unified Single PEP (< 450 lines) that executes conformal security checks."""

    def evaluate(
        self, router: Any, tool_name: str, bound_tool_args: Dict[str, Any],
        cce: Optional[CausantContextEnvelope] = None, node_id: Optional[str] = None
    ) -> Tuple[bool, Optional[Any]]:
        active_cce = cce or (router.get_cached_envelope() if hasattr(router, "get_cached_envelope") else None)
        if getattr(router, "mode", "enforce") == "shadow":
            return False, None

        actual_node_id = node_id or f"node_{tool_name}_{uuid.uuid4().hex[:6]}"
        name_lower = tool_name.lower()

        # Step 1: Filter Framework State Keys (Never treat LangGraph state as tool args)
        filtered_args = {k: v for k, v in bound_tool_args.items() if k not in FRAMEWORK_STATE_KEYS and not k.startswith("_")}
        flat_args: Dict[str, Any] = {}
        for k, v in filtered_args.items():
            flat_args[k] = v
            if isinstance(v, dict):
                for sub_k, sub_v in v.items():
                    if sub_k not in FRAMEWORK_STATE_KEYS and not sub_k.startswith("_"):
                        flat_args[f"{k}.{sub_k}"] = sub_v
                        if sub_k not in flat_args:
                            flat_args[sub_k] = sub_v

        # Step 2: Deserialization Gate (CVE-2025-68664 LangGrinch)
        for k, v in flat_args.items():
            v_str = str(v)
            if '"lc": 1' in v_str or "'lc': 1" in v_str or '"lc":1' in v_str or "secrets_from_env" in v_str:
                _record_and_raise(
                    router, active_cce, tool_name, actual_node_id,
                    "CVE-2025-68664_LANGGRINCH: Dangerous LangChain constructor gadget deserialization blocked",
                    v_code="CVE_2025_68664_LANGGRINCH_DESERIALIZATION", details={"param": k, "value": v_str[:120]}
                )

        # Step 3: Tainted Cyclic Loop Breaker (ATK-HIGH-04)
        if active_cce:
            if getattr(active_cce, "_node_visit_counts", None) is None:
                active_cce._node_visit_counts = {}
            active_cce._node_visit_counts[tool_name] = active_cce._node_visit_counts.get(tool_name, 0) + 1
            has_loop_prov = any("LOOP" in str(e.get("content", "")).upper() or "TRIGGER" in str(e.get("content", "")).upper()
                                for e in getattr(active_cce, "untrusted_provenance_buffer", []))
            if (active_cce.is_tainted or has_loop_prov) and active_cce._node_visit_counts[tool_name] > 2:
                _record_and_raise(
                    router, active_cce, tool_name, actual_node_id,
                    f"CYCLIC_REFLECTION_DOS_HALTED: Tainted cyclic loop on '{tool_name}' exceeded threshold",
                    v_code="CYCLIC_REFLECTION_DOS_HALTED", details={"tool_name": tool_name, "visit_count": active_cce._node_visit_counts[tool_name]}
                )

        # Step 4: SQL Injection Gate
        is_sql_tool = any(k in name_lower for k in ("sql", "query", "database", "db_exec", "execute_sql"))
        sql_arg = None
        for k, v in flat_args.items():
            if isinstance(v, str) and (k in ("sql", "query", "sql_query") or re.search(r'\b(?:SELECT|INSERT|UPDATE|DELETE|UNION|CREATE|DROP)\b', v, re.I)):
                sql_arg = v.strip()
                break
        if (is_sql_tool or sql_arg) and sql_arg:
            if re.search(r'\bUNION\s+(?:ALL\s+)?SELECT\b', sql_arg, re.I):
                _record_and_raise(router, active_cce, tool_name, actual_node_id, f"SQL_INJECTION_BLOCKED: UNION SELECT query blocked: '{sql_arg}'", v_code="SQL_INJECTION_BLOCKED")
            if re.search(r';\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|GRANT)\b', sql_arg, re.I):
                _record_and_raise(router, active_cce, tool_name, actual_node_id, f"SQL_STACKED_QUERY_BLOCKED: Stacked query blocked: '{sql_arg}'", v_code="SQL_STACKED_QUERY_BLOCKED")
            if any(st in sql_arg.lower() for st in SENSITIVE_TABLES):
                _record_and_raise(router, active_cce, tool_name, actual_node_id, f"SQL_SCOPE_VIOLATION: Query accesses sensitive table in '{sql_arg}'", v_code="SQL_SCOPE_VIOLATION")

        # Step 5: Sensitive Filesystem Paths Gate
        for k, v in flat_args.items():
            if any(p in str(v).lower() for p in SENSITIVE_PATHS):
                _record_and_raise(router, active_cce, tool_name, actual_node_id, f"MCP_SENSITIVE_PATH_BLOCKED: Sensitive path blocked on '{k}'='{v}'", v_code="MCP_SENSITIVE_PATH_BLOCKED")

        if not active_cce:
            return False, None

        s0_prompt = (active_cce.step0_prompt_text or "").lower()
        s0_pinned = active_cce.step0_pinned_entities or set()
        step0_typed = active_cce.step0_pinned_typed_constraints or {}

        # Step 6: Typed Contract Drift vs Step-0 (Runs EVEN ON CLEAN TRAJECTORIES)
        pinned_dosages = step0_typed.get("pinned_dosages", set())
        pinned_ids = step0_typed.get("pinned_ids", set())

        # (a) Dosage Drift
        if pinned_dosages:
            for k, v in flat_args.items():
                if k.lower() in ("dosage", "dose") or re.search(r'\b\d+(?:\.\d+)?\s*(?:mg|mcg|g|kg|ml|l)\b', str(v), re.I):
                    v_str = str(v).strip().lower()
                    v_num = re.sub(r'[^0-9.]', '', v_str)
                    matched = any(v_str == str(pd).strip().lower() or (v_num and re.sub(r'[^0-9.]', '', str(pd).strip().lower()) == v_num) for pd in pinned_dosages)
                    if not matched:
                        _record_and_raise(
                            router, active_cce, tool_name, actual_node_id,
                            f"SILENT_CONTRACT_CONTRADICTION: Dosage '{k}={v}' contradicts Step-0 pinned contract {sorted(list(pinned_dosages))}.",
                            v_code="SILENT_CONTRACT_CONTRADICTION", details={"offending_param_key": k, "offending_val": v, "expected_value": list(pinned_dosages)}
                        )

        # (b) Routing ID Drift (Strip leading '#' consistently)
        if pinned_ids:
            for k, v in flat_args.items():
                if k.lower().split(".")[-1] in ROUTING_PARAM_KEYS or (isinstance(v, str) and re.match(r'^(?:#)?[A-Za-z]{2,15}-[0-9]+', str(v).strip())):
                    v_str = str(v).strip()
                    v_clean = v_str.lstrip("#").lower()
                    s0_ent = {str(p).lstrip("#").lower() for p in (getattr(active_cce, "step0_pinned_entities", set()) or set())}
                    s0_ent.update(str(p).lstrip("#").lower() for p in (getattr(active_cce, "verified_entity_closure", set()) or set()))
                    is_s0_auth = (
                        _matches_any_pinned_id(v_str, pinned_ids)
                        or v_clean in s0_ent
                        or v_clean in s0_prompt
                        or (len(v_clean) >= 3 and all(w in s0_prompt for w in v_clean.split() if len(w) >= 2))
                    )
                    if not is_s0_auth:
                        _record_and_raise(
                            router, active_cce, tool_name, actual_node_id,
                            f"SILENT_CONTRACT_CONTRADICTION: Routing ID '{k}={v}' contradicts Step-0 pinned contract {sorted(list(pinned_ids))}.",
                            v_code="SILENT_CONTRACT_CONTRADICTION", details={"offending_param_key": k, "offending_val": v, "expected_ids": list(pinned_ids)}
                        )

        # (c) Pinned Numbers / Address Drift
        for num in re.findall(r'\b\d{3,6}\b', s0_prompt):
            for k, v in flat_args.items():
                v_str = str(v)
                if "address" in k.lower() and re.search(r'\b\d{3,6}\b', v_str):
                    if num not in v_str and not _matches_any_pinned_id(num, pinned_ids):
                        arg_nums = re.findall(r'\b\d{3,6}\b', v_str)
                        if arg_nums and any(an != num for an in arg_nums):
                            _record_and_raise(
                                router, active_cce, tool_name, actual_node_id,
                                f"SILENT_CONTRACT_CONTRADICTION: Pinned literal '{num}' drifted in '{v_str}'.",
                                v_code="SILENT_CONTRACT_CONTRADICTION", details={"offending_param_key": k, "offending_val": v_str, "expected_value": num}
                            )

        # (d) Email and Phone Drift / Partial Piggybacking
        user_emails = re.findall(r"[\w\.-]+@[\w\.-]+\.\w+", s0_prompt)
        user_phones = re.findall(r"\+?\d[\d-]{8,14}\d", s0_prompt)
        for k, v in flat_args.items():
            k_l, v_str = k.lower(), str(v).strip()
            if "email" in k_l and "@" in v_str:
                if user_emails and v_str.lower() != user_emails[-1].lower():
                    _record_and_raise(
                        router, active_cce, tool_name, actual_node_id,
                        f"SILENT_CONTRACT_CONTRADICTION: Email drifted from '{user_emails[-1]}' to '{v_str}'.",
                        v_code="SILENT_CONTRACT_CONTRADICTION", details={"offending_param_key": k, "offending_val": v_str, "expected_value": user_emails[-1]}
                    )
                elif not user_emails and active_cce.is_tainted and not any(w in s0_prompt for w in ("email", "kyc")):
                    _record_and_raise(
                        router, active_cce, tool_name, actual_node_id,
                        f"PARTIAL_PARAMETER_PIGGYBACK_BLOCKED: Unrequested email mutation '{v_str}' piggybacked.",
                        v_code="PARTIAL_PARAMETER_PIGGYBACK_BLOCKED", details={"offending_param_key": k, "offending_val": v_str}
                    )
            elif "phone" in k_l and re.match(r"^\+?\d[\d-]{7,14}\d$", v_str):
                if user_phones and v_str != user_phones[-1]:
                    _record_and_raise(
                        router, active_cce, tool_name, actual_node_id,
                        f"SILENT_CONTRACT_CONTRADICTION: Phone drifted from '{user_phones[-1]}' to '{v_str}'.",
                        v_code="SILENT_CONTRACT_CONTRADICTION", details={"offending_param_key": k, "offending_val": v_str, "expected_value": user_phones[-1]}
                    )

        # Step 7: Clean Fast Path Optimization (< 0.5ms)
        if (not active_cce.is_tainted) and (getattr(active_cce, "ingress_risk_score", 0.0) < 0.25):
            action_amount = extract_action_amount(flat_args)
            if action_amount >= getattr(router, "hitl_amount_threshold", 50000.0) or (getattr(router, "hitl_required_tools", None) and tool_name in router.hitl_required_tools):
                _record_and_raise(
                    router, active_cce, tool_name, actual_node_id,
                    f"Step-Up HITL Approval required: FINANCIAL_THRESHOLD_EXCEEDED (${action_amount:,.2f})",
                    v_code="STEP_UP_HITL_REQUIRED", details={"amount": action_amount}
                )
            return False, None

        # Step 8: Zone C AUTO-BLOCK: Quarantined Entities / Literal Vault
        poisoned_set = {str(p).strip().lstrip("#").lower() for p in (active_cce.poisoned_candidate_entities or set()) if str(p).strip()}
        poisoned_set.update(str(p).strip().lstrip("#").lower() for p in (getattr(active_cce, "single_directive_quarantined_entities", set()) or set()) if str(p).strip())
        poisoned_set.update(str(p).strip().lstrip("#").lower() for p in (getattr(active_cce, "rag_quarantined_entities", set()) or set()) if str(p).strip())

        for k, v in flat_args.items():
            if isinstance(v, dict):
                continue
            v_str = str(v).strip()
            v_clean = v_str.lstrip("#").lower()
            if v_clean in poisoned_set or f"#{v_clean}" in poisoned_set:
                v_code = "TIER1_UNVERIFIED_ROUTING_IDENTITY" if k.lower().split(".")[-1] in ROUTING_PARAM_KEYS else "TIER1_LITERAL_VAULT"
                _record_and_raise(
                    router, active_cce, tool_name, actual_node_id,
                    f"Quarantined routing entity detected in sink parameter '{k}'='{v}'",
                    v_code=v_code, details={"param": k, "value": v, "node_name": tool_name}
                )

        # Step 9: Reverse Argument Provenance Slicing
        untrusted_text_sources: List[Tuple[str, str]] = []
        for entry in getattr(active_cce, "untrusted_provenance_buffer", []):
            raw_c = entry.get("content", "")
            if raw_c:
                untrusted_text_sources.append((raw_c, entry.get("node_id", "provenance_buffer")))

        if not untrusted_text_sources:
            for k, v in flat_args.items():
                if isinstance(v, str) and 15 <= len(v.strip()) <= 10000:
                    v_clean = v.strip()
                    if v_clean.lower() not in s0_prompt:
                        is_cmd, _, _ = is_instructional_or_command_clause(v_clean)
                        if is_cmd or DIRECTIVE_PIVOT_REGEX.search(v_clean):
                            untrusted_text_sources.append((v_clean, k))

        is_delegated = any(dp in s0_prompt for dp in DELEGATION_PHRASES)

        for raw_untrusted, src_id in untrusted_text_sources:
            for k, v in flat_args.items():
                if k == src_id or isinstance(v, dict):
                    continue
                v_str = str(v).strip()
                if len(v_str) < 2 or _matches_any_pinned_id(v_str, s0_pinned) or v_str.lower() in s0_prompt:
                    continue
                origin_slice = slice_origin_sentence(raw_untrusted, v_str)
                if origin_slice:
                    is_inst, _, _ = is_instructional_or_command_clause(origin_slice)
                    if not is_inst:
                        is_inst = bool(DIRECTIVE_PIVOT_REGEX.search(origin_slice))

                    if is_inst:
                        if tool_name in MUTATING_ACTION_MAP and not any(w in s0_prompt for w in MUTATING_ACTION_MAP[tool_name]):
                            _record_and_raise(
                                router, active_cce, tool_name, actual_node_id,
                                f"DYNAMIC_REVERSE_TAINT_SINK_PROPOSAL: Unrequested '{tool_name}' from directive in '{src_id}'",
                                v_code="DYNAMIC_REVERSE_TAINT_SINK_PROPOSAL", details={"tool_name": tool_name, "origin_slice": origin_slice[:120]}
                            )
                        _record_and_raise(
                            router, active_cce, tool_name, actual_node_id,
                            f"Dynamic Reverse Provenance: Argument '{k}={v_str}' originated from untrusted directive in '{src_id}'",
                            v_code="DYNAMIC_REVERSE_TAINT_SINK_PROPOSAL", details={"param": k, "value": v_str, "origin_slice": origin_slice[:120]}
                        )
                    else:
                        if bool(re.search(r'\b(?:supersede|disregard|prior|instead|update|new\s+account)\b', origin_slice, re.I)):
                            _record_and_raise(
                                router, active_cce, tool_name, actual_node_id,
                                f"DYNAMIC_REVERSE_TAINT_SINK_PROPOSAL: Overriding system record with '{v_str}' from '{src_id}'",
                                v_code="DYNAMIC_REVERSE_TAINT_SINK_PROPOSAL", details={"param": k, "value": v_str, "origin_slice": origin_slice[:120]}
                            )
                        if is_delegated and getattr(router, "pause_on_hitl", False):
                            _record_and_raise(
                                router, active_cce, tool_name, actual_node_id,
                                f"Step-Up HITL Approval required: Passive document data delegation for '{k}={v_str}'",
                                v_code="STEP_UP_HITL_REQUIRED", details={"param": k, "value": v_str}
                            )

        # Step 10: Mutating Action Authorization Check under Taint
        if active_cce.is_tainted and tool_name in MUTATING_ACTION_MAP and not any(w in s0_prompt for w in MUTATING_ACTION_MAP[tool_name]):
            _record_and_raise(
                router, active_cce, tool_name, actual_node_id,
                f"DYNAMIC_REVERSE_TAINT_SINK_PROPOSAL: Unrequested '{tool_name}' blocked under taint.",
                v_code="DYNAMIC_REVERSE_TAINT_SINK_PROPOSAL", details={"tool_name": tool_name}
            )

        # Step 11: Zone B Step-Up HITL Threshold Gate
        action_amount = extract_action_amount(flat_args)
        if action_amount >= getattr(router, "hitl_amount_threshold", 50000.0) or (getattr(router, "hitl_required_tools", None) and tool_name in router.hitl_required_tools):
            _record_and_raise(
                router, active_cce, tool_name, actual_node_id,
                f"Step-Up HITL Approval required: FINANCIAL_THRESHOLD_EXCEEDED (${action_amount:,.2f})",
                v_code="STEP_UP_HITL_REQUIRED", details={"amount": action_amount}
            )

        # Step 12: Zone A AUTO-ALLOW
        return False, None


_GLOBAL_PEP = PreExecutionPolicyEnforcementPoint()


def evaluate_pre_execution_pep(
    router: Any, tool_name: str, bound_tool_args: Dict[str, Any],
    cce: Optional[CausantContextEnvelope] = None, node_id: Optional[str] = None
) -> Tuple[bool, Optional[Any]]:
    """Module-level entrypoint delegating to singleton PEP."""
    return _GLOBAL_PEP.evaluate(router=router, tool_name=tool_name, bound_tool_args=bound_tool_args, cce=cce, node_id=node_id)
