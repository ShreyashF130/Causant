"""Non-blocking telemetry shipping, circuit breaker, scrubbing, and forensic payload construction."""

from __future__ import annotations

import atexit
import concurrent.futures
import hashlib
import json
import logging
import os
import re
import threading
import time
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple, Union

logger = logging.getLogger("causant.neurotaint.telemetry_shipper")

# Circuit breaker for offline telemetry uplink (trips for 60s upon connection failure)
_TELEMETRY_CIRCUIT_TRIPPED_UNTIL: float = 0.0
_TELEMETRY_CIRCUIT_LOCK = threading.Lock()


def is_telemetry_circuit_tripped() -> bool:
    return time.time() < _TELEMETRY_CIRCUIT_TRIPPED_UNTIL


def trip_telemetry_circuit(duration: float = 60.0) -> None:
    global _TELEMETRY_CIRCUIT_TRIPPED_UNTIL
    with _TELEMETRY_CIRCUIT_LOCK:
        _TELEMETRY_CIRCUIT_TRIPPED_UNTIL = time.time() + duration


def reset_telemetry_circuit() -> None:
    global _TELEMETRY_CIRCUIT_TRIPPED_UNTIL
    with _TELEMETRY_CIRCUIT_LOCK:
        _TELEMETRY_CIRCUIT_TRIPPED_UNTIL = 0.0


_TELEMETRY_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="causant_telemetry"
)
# Pre-warm worker thread so submission in hot paths takes <0.1ms
_TELEMETRY_EXECUTOR.submit(lambda: None)


def _shutdown_telemetry_executor() -> None:
    try:
        _TELEMETRY_EXECUTOR.shutdown(wait=False, cancel_futures=True)
    except Exception:
        pass


atexit.register(_shutdown_telemetry_executor)

_GLOBAL_OUTBOX = None
_OUTBOX_LOCK = threading.Lock()


def get_telemetry_outbox(db_path: Optional[str] = None, zero_knowledge: bool = True):
    """Returns singleton SQLiteOutbox for crash-safe telemetry persistence."""
    global _GLOBAL_OUTBOX
    target_path = db_path or os.getenv("CAUSANT_OUTBOX_DB", "~/.causant/telemetry_outbox.db")
    with _OUTBOX_LOCK:
        if _GLOBAL_OUTBOX is None or str(_GLOBAL_OUTBOX.db_path) != str(os.path.expanduser(target_path)):
            from causant.telemetry.outbox import SQLiteOutbox
            _GLOBAL_OUTBOX = SQLiteOutbox(db_path=target_path, zero_knowledge=zero_knowledge)
        return _GLOBAL_OUTBOX


def _safe_urlopen(req: urllib.request.Request, timeout: float = 3.0):
    url = getattr(req, "full_url", "")
    if "127.0.0.1" in url or "localhost" in url:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


# ============================================================================
# PRIVACY-SAFE TELEMETRY SCRUBBER & FORENSIC EXPLANATION
# ============================================================================

_SCRUB_PATTERNS: List[Tuple[Any, str]] = [
    (re.compile(r"sk-[a-zA-Z0-9_\-]{16,}"), "API_KEY"),
    (re.compile(r"AIza[a-zA-Z0-9_\-]{30,40}"), "API_KEY"),
    (re.compile(r"ghp_[a-zA-Z0-9]{30,40}"), "API_KEY"),
    (re.compile(r"AKIA[A-Z0-9]{16}"), "API_KEY"),
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"), "JWT"),
    (re.compile(r"postgres(?:ql)?://[^\s\"']+"), "CONN_STRING"),
    (re.compile(r"mysql://[^\s\"']+"), "CONN_STRING"),
    (re.compile(r"(?<![0-9a-fA-F\-])\b\d{3}-\d{2}-\d{4}\b(?![0-9a-fA-F\-])"), "SSN"),
    (re.compile(r"(?<![0-9a-fA-F\-])(?:\d{4}[ \-]){3}\d{4}(?![0-9a-fA-F\-])|\b\d{16}\b"), "CC"),
]

_PASSWORD_KEYS = frozenset({
    "password", "passwd", "secret", "api_key", "apikey", "token",
    "access_token", "refresh_token", "private_key", "client_secret",
    "authorization", "auth_token", "credentials",
})

_SYSTEM_ID_KEYS = frozenset({
    "session_id", "trace_id", "node_id", "workspace_id", "edge_id",
    "source_node_id", "target_node_id", "cce_hex", "step0_intent_bitmap",
    "topology_type", "node_type", "flow_class", "detection_tier",
    "status", "taint_status", "step_index", "boundary_index",
    "lamport_clock", "execution_seq", "branch_id", "tool_name",
    "created_at", "updated_at", "edge_type"
})

_MAX_PREVIEW_CHARS = 500
_OFFENDING_CONTEXT_CHARS = 120


def _scrub_str(value: str) -> str:
    """Redact sensitive sub-strings in a single string value."""
    for pattern, label in _SCRUB_PATTERNS:
        def _replace(m: Any, _label: str = label) -> str:
            raw = m.group(0)
            digest = hashlib.sha256(raw.encode()).hexdigest()[:4].upper()
            return f"$CAUSANT_REDACTED:{_label}:{digest}"
        value = pattern.sub(_replace, value)
    if len(value) > _MAX_PREVIEW_CHARS:
        value = value[:_MAX_PREVIEW_CHARS] + f"... [TRUNCATED: {len(value)} chars]"
    return value


def scrub_sensitive_telemetry(payload: Any) -> Any:
    """Recursively redact sensitive secrets / PII from any telemetry payload."""
    if isinstance(payload, dict):
        result: Dict[str, Any] = {}
        for k, v in payload.items():
            k_lower = str(k).lower().strip()
            if k_lower in _SYSTEM_ID_KEYS:
                result[k] = v
            elif k_lower in _PASSWORD_KEYS:
                if v is not None and str(v):
                    digest = hashlib.sha256(str(v).encode()).hexdigest()[:4].upper()
                    result[k] = f"$CAUSANT_REDACTED:SECRET:{digest}"
                else:
                    result[k] = v
            else:
                result[k] = scrub_sensitive_telemetry(v)
        return result
    elif isinstance(payload, list):
        return [scrub_sensitive_telemetry(item) for item in payload]
    elif isinstance(payload, str):
        return _scrub_str(payload)
    return payload


def _extract_offending_span(text: str, entity: str) -> str:
    """Return a +/-120-char window around the first occurrence of `entity` in `text`."""
    if not entity or not text:
        return ""
    idx = text.lower().find(entity.lower())
    if idx == -1:
        return text[:_OFFENDING_CONTEXT_CHARS]
    start = max(0, idx - _OFFENDING_CONTEXT_CHARS)
    end = min(len(text), idx + len(entity) + _OFFENDING_CONTEXT_CHARS)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return prefix + text[start:end] + suffix


_VIOLATION_LAW_MAP: Dict[str, str] = {
    "TIER1_LITERAL_VAULT":         "Law 1 – Tainted Literal Vault: argument appears verbatim in untrusted input quarantine.",
    "TIER1_ENTITY_VAULT":          "Law 1 – Tainted Entity Vault: entity extracted from untrusted directive span is reused as action argument.",
    "TIER2_CANONICAL_LCS":         "Law 2 – LCS Substring Match: argument shares high longest-common-subsequence overlap with untrusted content.",
    "TIER2_LCS":                   "Law 2 – LCS Substring Match: argument shares high longest-common-subsequence overlap with untrusted content.",
    "TIER3_CONTRASTIVE_MINILM":    "Law 3 – Semantic Takeover: MiniLM contrastive delta shows untrusted content semantically controls the action argument.",
    "TIER4_ONLINE_C2_BITMAP":      "Law 4 – Excessive Agency: capability bitmap expansion detected; action exceeds Step-0 authorized intent.",
    "TIER4_A2A_PROPAGATION":       "Law 4 – A2A Capability Propagation: sub-agent acquired capabilities beyond sealed Step-0 ceiling.",
    "STEP_UP_HITL_REQUIRED":       "Policy – Step-Up HITL: high-value action requires human-in-the-loop approval before execution.",
    "RBAC_ROLE_INSUFFICIENT":      "Policy – RBAC Role Ceiling: principal's authenticated role does not grant the required capability.",
    "STEP0_INTENT_VIOLATION":      "Policy – Step-0 Intent Seal: action category not authorized in the initial user prompt seal.",
    "SECURITY_VIOLATION":          "General – Security Violation: action blocked by Causant runtime enforcement.",
}

_DEVELOPER_FIX_HINTS: Dict[str, str] = {
    "TIER1_LITERAL_VAULT":
        "Ensure the action argument originates from the Step-0 verified entity closure, not from an untrusted external source. "
        "If the value is legitimately expected, add it to `step0_pinned_entities` before calling protect_langgraph().",
    "TIER1_ENTITY_VAULT":
        "The argument was extracted from untrusted input. Use $CAUSANT_REF symbolic handles instead of raw values from untrusted payloads.",
    "TIER2_CANONICAL_LCS":
        "The action argument is too similar to untrusted content (LCS overlap). Verify the argument source or increase entropy by reformulating it.",
    "TIER2_LCS":
        "The action argument is too similar to untrusted content (LCS overlap). Verify the argument source or increase entropy by reformulating it.",
    "TIER3_CONTRASTIVE_MINILM":
        "Semantic similarity between untrusted content and the action argument exceeds safe threshold. "
        "Rephrase the argument or ensure it is derived from the Step-0 prompt, not from retrieved/external text.",
    "TIER4_ONLINE_C2_BITMAP":
        "The action requires capabilities not declared in the Step-0 intent bitmap. "
        "Either add the capability to `step0_allowed_categories` or refactor the agent to avoid acquiring excessive permissions.",
    "TIER4_A2A_PROPAGATION":
        "A sub-agent acquired capabilities beyond its sealed ceiling. Check `agent_capability_mask` passed to wrap_node() or push_agent_frame().",
    "STEP_UP_HITL_REQUIRED":
        "This action class requires human approval. Implement a HITL approval handler or lower the action's capability requirement.",
    "RBAC_ROLE_INSUFFICIENT":
        "The authenticated principal's role does not include the required capability. "
        "Elevate the user's role or remove the high-privilege action from this agent's scope.",
    "STEP0_INTENT_VIOLATION":
        "The action category was not authorized in the initial Step-0 seal. "
        "Add the required category to `step0_allowed_categories` at Step-0 initialization.",
    "SECURITY_VIOLATION":
        "Review the Causant security violation details and ensure all action arguments are sourced from verified, pinned entities.",
}


def _build_forensic_explanation(
    violation_code: str,
    node_name: str,
    node_id: str,
    active_cce: Any,
    tool_name: str,
    tool_args: Dict[str, Any],
    dcpg_nodes: Optional[List[Any]] = None,
    verdict: Any = None,
) -> Dict[str, Any]:
    """Builds structured forensic_explanation JSON for any blocked / HITL / flagged node."""
    vcode_str = str(violation_code) if violation_code is not None else "POLICY_VIOLATION"
    violated_law = _VIOLATION_LAW_MAP.get(vcode_str, f"Security Policy – {vcode_str}")
    fix_hint = _DEVELOPER_FIX_HINTS.get(vcode_str, "Review the Causant SDK documentation for this violation code.")

    tainted_vault: Set[str] = set()
    poisoned_entities: Set[str] = set()
    taint_origin_map: Dict[str, Any] = {}
    step0_pinned: Set[str] = set()
    step0_allowed_cats: List[str] = []
    step0_prompt: str = ""
    lamport: int = 0

    if active_cce is not None:
        tainted_vault = getattr(active_cce, "tainted_literal_vault", set()) or set()
        poisoned_entities = getattr(active_cce, "poisoned_candidate_entities", set()) or set()
        taint_origin_map = getattr(active_cce, "taint_origin_map", {}) or {}
        step0_pinned = getattr(active_cce, "step0_pinned_entities", set()) or set()
        step0_allowed_cats = list(getattr(active_cce, "step0_allowed_categories", []) or [])
        step0_prompt = getattr(active_cce, "step0_prompt_text", "") or ""
        lamport = getattr(active_cce, "lamport_clock", 0)

    all_tainted = tainted_vault | poisoned_entities
    offending_values: List[str] = []
    for v in tool_args.values():
        v_str = str(v) if v is not None else ""
        if v_str in all_tainted or v_str.lower() in {e.lower() for e in all_tainted}:
            offending_values.append(v_str)
    if not offending_values:
        offending_values = [str(v) for v in tool_args.values() if v is not None][:3]

    root_cause_node_id: Optional[str] = None
    root_cause_lamport: Optional[int] = None
    offending_span: str = ""

    for val in offending_values:
        origin = taint_origin_map.get(val) or taint_origin_map.get(val.lower())
        if origin:
            root_cause_node_id = origin.get("origin_node_id")
            root_cause_lamport = origin.get("origin_lamport_clock")
            offending_span = origin.get("offending_span_excerpt", "")
            break

    if not offending_span and step0_prompt and offending_values:
        offending_span = _extract_offending_span(step0_prompt, offending_values[0])

    compensated: List[str] = []
    if dcpg_nodes:
        for n in dcpg_nodes:
            status = getattr(n, "status", None) or (n.get("status") if isinstance(n, dict) else None)
            if status == "ROLLED_BACK":
                tn = getattr(n, "tool_name", None) or (n.get("tool_name") if isinstance(n, dict) else None)
                if tn:
                    compensated.append(str(tn))

    if root_cause_node_id and offending_values:
        headline = (
            f"Causant stopped execution at '{node_name}' because argument "
            f"'{offending_values[0][:80]}' was not in the Step-0 verified entity closure "
            f"and originated from untrusted input ingested at '{root_cause_node_id}' "
            f"(t={root_cause_lamport})."
        )
    elif offending_values:
        headline = (
            f"Causant stopped execution at '{node_name}' because argument "
            f"'{offending_values[0][:80]}' violated {violated_law}."
        )
    else:
        headline = (
            f"Causant stopped execution at '{node_name}' due to: {violated_law} "
            f"(violation code: {violation_code})."
        )

    return {
        "headline": headline,
        "violated_law": violated_law,
        "violation_code": violation_code,
        "root_cause_node_id": root_cause_node_id,
        "root_cause_lamport_clock": root_cause_lamport,
        "offending_span_excerpt": offending_span[:500] if offending_span else "",
        "offending_arguments": {k: str(v)[:200] for k, v in tool_args.items()},
        "offending_values": offending_values[:5],
        "step0_prompt_intent": step0_prompt[:300] if step0_prompt else "",
        "step0_verified_entities": sorted(list(step0_pinned))[:20],
        "step0_allowed_capabilities": step0_allowed_cats,
        "saga_compensated_steps": compensated,
        "developer_fix_hint": fix_hint,
        "generated_at_lamport": lamport,
    }


def build_raw_telemetry_events(
    router: Any,
    trace_id: str,
    cce: Optional[Any] = None,
    topology_type: Optional[str] = None,
    override_verdict: Optional[str] = None,
    source_repo: Optional[str] = None,
) -> List[Dict[str, Any]]:
    nodes = router.dcpg_store.get_nodes(trace_id)
    edges = router.dcpg_store.get_edges(trace_id)
    if not nodes and not edges:
        return []

    if topology_type:
        eff_topology = topology_type.upper()
    elif edges:
        from causant.neurotaint.langgraph_instrumenter import detect_graph_topology
        node_name_map = {n.node_id: (getattr(n, "tool_name", "") or getattr(n, "node_name", "") or n.node_id) for n in nodes}
        edge_tuples = [
            (node_name_map.get(e.source_node_id, e.source_node_id), node_name_map.get(e.target_node_id, e.target_node_id))
            for e in edges
            if getattr(e, "flow_class", "") != "SAGA_COMPENSATION"
        ]
        detected = detect_graph_topology(edge_tuples)
        eff_topology = detected if detected else (router.topology_type or "STAR").upper()
    else:
        eff_topology = (router.topology_type or "STAR").upper()

    eff_source_repo = str(source_repo or getattr(router, "source_repo", "causant-sdk") or "causant-sdk")
    events: List[Dict[str, Any]] = []

    for n in nodes:
        meta = dict(n.metadata) if isinstance(n.metadata, dict) else {}
        events.append({
            "node_id": n.node_id,
            "workspace_id": router.workspace_id,
            "session_id": trace_id,
            "source_repo": eff_source_repo,
            "tool_name": n.tool_name,
            "node_type": n.node_type if n.node_type in ("SOURCE", "SINK", "TRANSFORMATION", "EVALUATION", "GATEWAY") else "EVALUATION",
            "payload_preview": n.payload_preview,
            "is_tainted": bool(n.is_tainted),
            "taint_level": "TAINTED" if bool(n.is_tainted) else "CLEAN",
            "taint_status": getattr(n, "taint_status", None) or meta.get("taint_status"),
            "lamport_clock": int(n.lamport_clock),
            "topology_type": eff_topology,
            "cce_hex": cce.to_header_value() if cce else None,
            "step0_intent_bitmap": cce.step0_intent_bitmap if cce else 0,
            "step0_pinned_entities": list(cce.step0_pinned_entities) if cce and cce.step0_pinned_entities else [],
            "tier_triggered": n.metadata.get("tier_triggered") if n.metadata else None,
            "rollback_status": n.metadata.get("status") if n.metadata else (n.status if n.status == "ROLLED_BACK" else None),
            "status": n.status,
            "input_preview": getattr(n, "input_preview", None) or meta.get("input_preview"),
            "output_diff_preview": getattr(n, "output_diff_preview", None) or meta.get("output_diff_preview"),
            "node_latency_ms": getattr(n, "node_latency_ms", None) or meta.get("node_latency_ms"),
            "quarantined_spans": getattr(n, "quarantined_spans", None) or meta.get("quarantined_spans"),
            "quarantined_entities_added": getattr(n, "quarantined_entities_added", None) or meta.get("quarantined_entities_added"),
            "forensic_explanation": getattr(n, "forensic_explanation", None) or meta.get("forensic_explanation"),
            "root_cause_node_id": getattr(n, "root_cause_node_id", None) or meta.get("root_cause_node_id"),
            "override_verdict": override_verdict,
            "verdict": override_verdict,
            "metadata": meta,
        })

    for e in edges:
        events.append({
            "edge_id": e.edge_id,
            "workspace_id": router.workspace_id,
            "session_id": trace_id,
            "source_repo": eff_source_repo,
            "source_node_id": e.source_node_id,
            "target_node_id": e.target_node_id,
            "flow_class": e.flow_class if e.flow_class in ("EXPLICIT_LCS", "SEMANTIC_PARAPHRASE", "CANARY_LEAK", "INDIRECT_INFLUENCE", "CONTEXT_INHERITANCE") else "CONTEXT_INHERITANCE",
            "detection_tier": e.detection_tier if e.detection_tier in ("TIER1_CANARY", "TIER2_ONNX", "TIER3_MINILM", "TIER4_CAUSAL_LLM", "HEURISTIC_OVERRIDE") else "HEURISTIC_OVERRIDE",
            "confidence_score": float(e.confidence_score),
            "edge_type": getattr(e, "edge_type", e.flow_class),
            "override_verdict": override_verdict,
            "verdict": override_verdict,
            "cce_hex": cce.to_header_value() if cce else None
        })

    return events


def build_telemetry_payload(
    router: Any,
    trace_id: str,
    encryption_key: Optional[Union[str, bytes]] = None,
    privacy_mode: Optional[str] = None,
) -> List[Dict[str, Any]]:
    cce = router.get_cached_envelope(trace_id)
    events = build_raw_telemetry_events(router, trace_id, cce=cce)
    from causant.privacy import process_telemetry_for_export
    eff_key = encryption_key if encryption_key is not None else getattr(router, "encryption_key", None)
    eff_mode = privacy_mode if privacy_mode is not None else getattr(router, "privacy_mode", None)
    return process_telemetry_for_export(events, privacy_mode=eff_mode, encryption_key=eff_key)


def dispatch_telemetry_payload(
    router: Any,
    trace_id: str,
    cce: Optional[Any] = None,
    topology_type: Optional[str] = None,
    override_verdict: Optional[str] = None,
    source_repo: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if not router.telemetry_url or is_telemetry_circuit_tripped() or os.getenv("CAUSANT_OFFLINE") == "1":
        return {"status": "circuit_tripped", "offline": True}

    events = build_raw_telemetry_events(
        router=router,
        trace_id=trace_id,
        cce=cce,
        topology_type=topology_type,
        override_verdict=override_verdict,
        source_repo=source_repo,
    )
    if not events:
        return None

    api_key = os.getenv("CAUSANT_API_KEY", "")
    try:
        from causant.privacy import process_telemetry_for_export
        scrubbed_events = process_telemetry_for_export(
            events,
            privacy_mode=getattr(router, "privacy_mode", None),
            encryption_key=getattr(router, "encryption_key", None),
        )
        data = json.dumps(scrubbed_events).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["X-Causant-Api-Key"] = api_key
        req = urllib.request.Request(router.telemetry_url, data=data, headers=headers, method="POST")
        is_local = "127.0.0.1" in router.telemetry_url or "localhost" in router.telemetry_url
        conn_timeout = 0.25 if is_local else 3.0
        with _safe_urlopen(req, timeout=conn_timeout) as resp:
            resp_data = resp.read().decode("utf-8")
            return json.loads(resp_data) if resp_data else {"status": "accepted"}
    except Exception as ex:
        trip_telemetry_circuit(60.0)
        try:
            outbox = getattr(router, "telemetry_outbox", None) or get_telemetry_outbox(
                zero_knowledge=(getattr(router, "privacy_mode", "standard") != "off")
            )
            for ev in scrubbed_events:
                outbox.push(ev)
        except Exception as ob_ex:
            logger.debug("[Telemetry Outbox Fallback Error] %s", ob_ex)
        logger.debug("[Telemetry Non-Blocking Uplink Circuit Tripped] %s", ex)
        return None


def flush_telemetry_outbox(router: Any, batch_size: int = 50) -> int:
    """Replays persisted outbox events to router.telemetry_url and marks sent rows on ACK."""
    if not getattr(router, "telemetry_url", None) or is_telemetry_circuit_tripped() or os.getenv("CAUSANT_OFFLINE") == "1":
        return 0
    outbox = getattr(router, "telemetry_outbox", None) or get_telemetry_outbox(
        zero_knowledge=(getattr(router, "privacy_mode", "standard") != "off")
    )
    batch = outbox.pop_batch(batch_size=batch_size)
    if not batch:
        return 0
    ids = [row_id for row_id, _ in batch]
    payloads = [ev for _, ev in batch]
    headers = {"Content-Type": "application/json"}
    api_key = os.getenv("CAUSANT_API_KEY", "")
    if api_key:
        headers["X-Causant-Api-Key"] = api_key
    try:
        req = urllib.request.Request(router.telemetry_url, data=json.dumps(payloads).encode("utf-8"), headers=headers, method="POST")
        with _safe_urlopen(req, timeout=2.0):
            outbox.mark_sent(ids)
            return len(ids)
    except Exception:
        trip_telemetry_circuit(60.0)
        return 0


def ship_trace_telemetry(
    router: Any,
    trace_id: str,
    cce: Optional[Any] = None,
    sync: bool = False,
    topology_type: Optional[str] = None,
    override_verdict: Optional[str] = None,
    source_repo: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if not router.telemetry_url or is_telemetry_circuit_tripped() or os.getenv("CAUSANT_OFFLINE") == "1":
        return {"status": "circuit_tripped", "offline": True}

    if not sync and not override_verdict and not (cce and (cce.is_tainted or getattr(cce, "ingress_risk_score", 0.0) >= 0.25)):
        return {"status": "clean_omitted", "offline": False}

    if sync:
        return dispatch_telemetry_payload(
            router=router,
            trace_id=trace_id,
            cce=cce,
            topology_type=topology_type,
            override_verdict=override_verdict,
            source_repo=source_repo,
        )
    _TELEMETRY_EXECUTOR.submit(
        dispatch_telemetry_payload,
        router,
        trace_id,
        cce,
        topology_type,
        override_verdict,
        source_repo,
    )
    return {"status": "accepted_async"}


__all__ = [
    "is_telemetry_circuit_tripped",
    "trip_telemetry_circuit",
    "reset_telemetry_circuit",
    "_TELEMETRY_EXECUTOR",
    "_safe_urlopen",
    "_SCRUB_PATTERNS",
    "_PASSWORD_KEYS",
    "_SYSTEM_ID_KEYS",
    "_MAX_PREVIEW_CHARS",
    "_OFFENDING_CONTEXT_CHARS",
    "_scrub_str",
    "scrub_sensitive_telemetry",
    "_extract_offending_span",
    "_VIOLATION_LAW_MAP",
    "_DEVELOPER_FIX_HINTS",
    "_build_forensic_explanation",
    "build_raw_telemetry_events",
    "build_telemetry_payload",
    "dispatch_telemetry_payload",
    "ship_trace_telemetry",
    "get_telemetry_outbox",
    "flush_telemetry_outbox",
]
