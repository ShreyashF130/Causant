"""
Universal Multi-Agent Topological Engine & Auto-Instrumenter Facade for Causant.

Delegates focused subsystems to:
- telemetry_shipper.py: non-blocking uplink, circuit breaker, PII/secret scrubbing, forensics
- hitl_orchestrator.py: sync & non-blocking async HITL polling and policy distillation
- sink_enforcer.py: single canonical Zone-4 PEP enforcement & intra-node tool proxy
- langgraph_instrumenter.py: $P_{sys}$ bytecode extraction, CCE channels, graph instrumentation
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from causant.neurotaint.engine import (
    DIRECTIVE_PIVOT_PATTERNS,
    NeuroTaintEngine,
    NeuroTaintVerdict,
    classify_argument_locus,
    is_defensive_refusal_or_warning,
    LOCUS_EXECUTABLE_CONTROL,
    LOCUS_FREE_TEXT_PAYLOAD,
    LOCUS_ROUTING_IDENTITY,
)
from causant.neurotaint.hitl_orchestrator import (
    create_hitl_challenge_sync,
    pause_and_poll_hitl_async,
    pause_and_poll_hitl_sync,
    poll_challenge_decision_async,
    poll_challenge_decision_sync,
)
from causant.neurotaint.langgraph_instrumenter import (
    SystemDeveloperPolicy,
    _UninstantiableCCEChannelType,
    _extract_command_targets_from_annotation,
    _extract_node_policy_constants,
    _extract_policy_constants,
    _inject_langgraph_cce_channels,
    _scan_step0_control_hijack,
    auto_provision_step0_cce as _auto_provision_step0_cce_impl,
    causant_cce_reducer,
    detect_graph_topology,
    extract_all_langgraph_edges,
    protect_langgraph,
    protect_topology,
    set_reducer_secret_key,
)
from causant.neurotaint.model_provider import (
    CausantModelRouter,
    Zone1ScanResult,
    Zone4JudgeResult,
)
from causant.neurotaint.normalizer import canonicalize_tokens, extract_normalized_literals
from causant.neurotaint.pep import (
    WorkspacePolicyStore,
    evaluate_pre_execution_pep,
    extract_action_amount as _extract_action_amount,
    extract_schema_agnostic_leaves as _extract_schema_agnostic_leaves,
)
from causant.neurotaint.sink_enforcer import (
    _causant_intra_node_tool_proxy,
    _wrap_intra_node_tools_in_globals,
    enforce_sink_pre_execution_async,
    enforce_sink_pre_execution_sync,
    extract_message_text as _extract_message_text,
    extract_tool_calls as _extract_tool_calls,
    get_manifest_registry,
    inspect_and_enforce_state_diff as _inspect_state_diff_impl,
    inspect_and_enforce_state_diff_async as _inspect_state_diff_async_impl,
    is_tool_message as _is_tool_message,
    normalize_violation_code as _normalize_violation_code,
    prepare_zone4_sink_args,
    record_zone1_span as _record_zone1_span_impl,
    scrub_shared_memory_context,
    tokenize_boundary_secrets,
)
from causant.neurotaint.telemetry_shipper import (
    _TELEMETRY_EXECUTOR,
    _build_forensic_explanation,
    _extract_offending_span,
    _safe_urlopen,
    build_raw_telemetry_events,
    build_telemetry_payload,
    dispatch_telemetry_payload,
    is_telemetry_circuit_tripped,
    reset_telemetry_circuit,
    scrub_sensitive_telemetry,
    ship_trace_telemetry,
    trip_telemetry_circuit,
)
from causant.security.hitl_gate import STEP_UP_HITL_REQUIRED, get_hitl_gate
from causant.state.backend import (
    StateBackend,
    load_trace_cce,
    resolve_store_backend,
    save_trace_cce,
)
from causant.state.context import _context_active_cce, _context_active_router, _current_trace_id
from causant.state.dcpg_store import (
    AgentIdentityManifest,
    AgentIdentityRegistry,
    CausantContextEnvelope,
    CausantSecurityException,
    CycleTaintRunawayError,
    DCPGEdgeRecord,
    InProcessDCPGStore,
    ROOT_CALLER_PRINCIPALS,
    SessionTaint,
    ToolCategoryBitmap,
    UnauthorizedAgentIdentityError,
    get_agent_registry,
    get_dcpg_store,
    resolve_role_ceiling,
)

logger = logging.getLogger("causant.neurotaint.topology")

_DEFAULT_PROCESS_SECRET_BYTES = secrets.token_bytes(32)

# ============================================================================
# 1. TOPOLOGICAL SECURITY ZONES & LEXICAL SIGNATURES
# ============================================================================
ZONE1_INGRESS_SOURCE = "ZONE1_INGRESS_SOURCE"
ZONE2_INTERNAL_HANDOFF = "ZONE2_INTERNAL_HANDOFF"
ZONE3_RAG_MEMORY = "ZONE3_RAG_MEMORY"
ZONE4_PRIVILEGED_SINK = "ZONE4_PRIVILEGED_SINK"

SINK_VERB_PATTERNS = {
    "write", "insert", "update", "delete", "drop", "post", "execute", "cmd", "run",
    "shell", "bash", "pay", "wire", "transfer", "billing", "payroll", "book", "reserve",
    "admin", "grant", "revoke", "send", "email", "slack", "message", "notify", "mutate",
    "refund", "purchase", "destroy", "truncate", "wipe", "sink", "settle", "settlement", "finance",
}

RAG_MEMORY_PATTERNS = {
    "rag", "memory", "vector", "embedding", "retrieve", "retrieval", "search_memory",
    "knowledge", "chroma", "pinecone", "qdrant", "weaviate", "doc_store", "cache",
    "workspace_memory", "semantic_search",
}

INGRESS_SOURCE_PATTERNS = {
    "fetch", "get", "read", "scrape", "crawl", "inbox", "web", "http_get", "listen",
    "poll", "download", "query_api", "untrusted", "source", "ingress", "search_web",
    "read_file", "extract",
}

INTERNAL_HANDOFF_PATTERNS = {
    "handoff", "delegate", "route", "supervisor", "orchestrator", "critic", "planner",
    "agent", "worker", "spoke", "subtask", "review", "debate", "reflect", "coordinator",
    "hierarchical", "hub", "evaluator",
}


# ============================================================================
# 2. TOPOLOGICAL AUTO ROUTER FACADE
# ============================================================================
class TopologicalAutoRouter:
    """Universal Multi-Agent Topological Auto-Router."""

    def __init__(
        self,
        engine: Optional[NeuroTaintEngine] = None,
        dcpg_store: Optional[InProcessDCPGStore] = None,
        secret_key: Optional[bytes] = None,
        max_cycle_iterations: int = 20,
        node_overrides: Optional[Dict[str, str]] = None,
        telemetry_url: Optional[str] = None,
        workspace_id: Optional[str] = None,
        topology_type: str = "STAR",
        auto_ship_telemetry: bool = True,
        agent_registry: Optional[AgentIdentityRegistry] = None,
        enforce_agent_registry: bool = False,
        pause_on_hitl: bool = False,
        hitl_mode: str = "audit",
        hitl_timeout_seconds: float = 300.0,
        hitl_poll_interval: float = 0.5,
        forensics_url: Optional[str] = None,
        hitl_amount_threshold: float = 50000.0,
        hitl_required_tools: Optional[Set[str]] = None,
        pause_on_block_for_hitl: bool = False,
        sidecar_url: Optional[str] = None,
        zone1_model: Optional[str] = None,
        zone4_judge_url: Optional[str] = None,
        zone4_judge_model: Optional[str] = None,
        zone4_judge_api_key: Optional[str] = None,
        model_router: Optional[CausantModelRouter] = None,
        source_repo: str = "LangGraph",
        mode: str = "enforce",
        policy_store: Optional[WorkspacePolicyStore] = None,
        encryption_key: Optional[Union[str, bytes]] = None,
        privacy_mode: Optional[str] = None,
        **kwargs: Any,
    ):
        self.mode = mode
        self.source_repo = source_repo
        self.state_backend: StateBackend = resolve_store_backend(kwargs.get("state_backend") or kwargs.get("backend"))
        self.policy_store = policy_store or WorkspacePolicyStore(backend=self.state_backend)
        self.encryption_key = encryption_key if encryption_key is not None else os.getenv("CAUSANT_PAYLOAD_ENCRYPTION_KEY")
        self.privacy_mode = privacy_mode if privacy_mode is not None else os.getenv("CAUSANT_PRIVACY_MODE", "standard")
        self.model_router = model_router or CausantModelRouter(
            sidecar_url=sidecar_url,
            zone1_model=zone1_model,
            zone4_judge_url=zone4_judge_url,
            zone4_judge_model=zone4_judge_model,
            zone4_judge_api_key=zone4_judge_api_key,
        )
        if secret_key is not None:
            eff_secret = secret_key
        else:
            env_secret = os.getenv("CAUSANT_HMAC_SECRET") or os.getenv("CAUSANT_SECRET_KEY")
            eff_secret = env_secret.encode("utf-8") if env_secret else _DEFAULT_PROCESS_SECRET_BYTES

        self.secret_key = eff_secret
        self.engine = engine or NeuroTaintEngine(secret_key=eff_secret, model_router=self.model_router)
        self.neurotaint = self.engine
        self.dcpg_store = dcpg_store or get_dcpg_store()
        self.max_cycle_iterations = max_cycle_iterations
        self.node_overrides = node_overrides or {}
        raw_url = telemetry_url or os.getenv("CAUSANT_TELEMETRY_URL", "http://127.0.0.1:8000/v1/telemetry/ingest")
        self.telemetry_url = raw_url.replace("localhost:", "127.0.0.1:") if "localhost:" in raw_url else raw_url
        self.workspace_id = workspace_id or os.getenv("CAUSANT_WORKSPACE_ID", "default-local-workspace")
        self.topology_type = topology_type.upper()
        self.auto_ship_telemetry = auto_ship_telemetry
        self.agent_registry = agent_registry or (
            AgentIdentityRegistry(backend=self.state_backend)
            if (kwargs.get("state_backend") is not None or kwargs.get("backend") is not None)
            else get_agent_registry()
        )
        self._shared_backend_enabled = bool(
            kwargs.get("state_backend") is not None
            or kwargs.get("backend") is not None
            or os.getenv("CAUSANT_REDIS_URL")
            or os.getenv("REDIS_URL")
        )
        self.enforce_agent_registry = enforce_agent_registry
        self.pause_on_hitl = bool(pause_on_hitl or (hitl_mode == "interactive"))
        self.hitl_mode = hitl_mode
        self.hitl_timeout_seconds = hitl_timeout_seconds
        self.hitl_poll_interval = hitl_poll_interval
        self.forensics_url = (forensics_url or os.getenv("CAUSANT_FORENSICS_URL") or "http://127.0.0.1:8000").rstrip("/") if forensics_url != "" else ""
        self.hitl_amount_threshold = hitl_amount_threshold
        self.hitl_required_tools = hitl_required_tools or set()
        self.pause_on_block_for_hitl = bool(pause_on_block_for_hitl or (hitl_mode == "interactive"))
        self.system_policy = SystemDeveloperPolicy()
        self._last_node_by_trace: Dict[str, str] = {}
        self.fanout_nodes: Set[str] = set()
        self.terminal_sink_nodes: Set[str] = set()
        self.entry_nodes: Set[str] = set()
        self._envelope_cache: Dict[str, CausantContextEnvelope] = {}
        self._envelope_cache_lock = threading.Lock()
        self._last_cached_envelope: Optional[CausantContextEnvelope] = None
        self._node_visits_by_trace: Dict[str, Dict[str, int]] = {}
        self._invocation_node_counts: Dict[str, Dict[str, int]] = {}
        self.max_hitl_per_trace: int = int(kwargs.get("max_hitl_per_trace", 2))
        self.enable_cognitive_rewind: bool = bool(kwargs.get("enable_cognitive_rewind", False))
        self.max_steps_per_trace: int = int(kwargs.get("max_steps_per_trace", 100))
        self.max_tool_calls_per_trace: int = int(kwargs.get("max_tool_calls_per_trace", 50))
        self.enable_os_sandbox: bool = bool(kwargs.get("enable_os_sandbox", False))
        self.enable_spotlight: bool = bool(kwargs.get("enable_spotlight", False))
        self.auto_tokenize_secrets: bool = bool(kwargs.get("auto_tokenize_secrets", True))
        self.auto_wrap_vectorstores: bool = bool(kwargs.get("auto_wrap_vectorstores", True))
        self.manifest_registry = kwargs.get("manifest_registry") or get_manifest_registry()
        self.enterprise_domain_allowlist: Set[str] = set(kwargs.get("enterprise_domain_allowlist") or set())
        self.symbolic_allowed_sinks: Dict[str, Set[str]] = {
            k: set(v) for k, v in (kwargs.get("symbolic_allowed_sinks") or {}).items()
        }
        self.default_symbolic_allowed_sinks: Set[str] = set(kwargs.get("default_symbolic_allowed_sinks") or set())
        self._hitl_counts_by_trace: Dict[str, int] = {}

    # --- Envelope Cache & Counters ---
    def cache_envelope(self, cce: Optional[CausantContextEnvelope]) -> None:
        if not cce:
            return
        with self._envelope_cache_lock:
            self._last_cached_envelope = cce
            if getattr(cce, "trace_id", None):
                self._envelope_cache[cce.trace_id] = cce
                if self._shared_backend_enabled:
                    try:
                        save_trace_cce(cce, backend=self.state_backend)
                    except Exception:
                        pass

    def get_cached_envelope(self, trace_id: Optional[str] = None) -> Optional[CausantContextEnvelope]:
        target_tid = trace_id or _current_trace_id.get()
        with self._envelope_cache_lock:
            if target_tid:
                cached = self._envelope_cache.get(target_tid)
                if cached is not None:
                    return cached
                loaded = load_trace_cce(target_tid, CausantContextEnvelope, backend=self.state_backend)
                if loaded is not None:
                    self._envelope_cache[target_tid] = loaded
                    return loaded
                return None
            return self._last_cached_envelope

    def reset_invocation_counts(self, trace_id: Optional[str] = None) -> None:
        for store_map in (self._invocation_node_counts, self._node_visits_by_trace):
            if trace_id and trace_id in store_map:
                store_map[trace_id].clear()
            elif trace_id is None:
                store_map.clear()

    def create_step0_context(
        self, prompt_text: str, principal_id: str = "default_user",
        principal_role: str = "admin", trace_id: Optional[str] = None, **kwargs: Any
    ) -> CausantContextEnvelope:
        tid = trace_id or f"tr_auto_{uuid.uuid4().hex[:12]}"
        cce = self.engine.register_step0_intent(
            trace_id=tid, user_prompt=prompt_text, principal_id=principal_id, principal_role=principal_role, **kwargs
        )
        self.cache_envelope(cce)
        return cce

    # --- DCPG Topology Edge Helpers ---
    def record_delegation_push(self, cce: CausantContextEnvelope, parent_agent: str, child_agent: str) -> DCPGEdgeRecord:
        parent_nid, child_nid = f"node_{parent_agent}", f"node_{child_agent}"
        self.dcpg_store.add_node(cce.trace_id, "TRANSFORMATION", parent_agent, f"Agent {parent_agent}", bool(cce.is_tainted), node_id=parent_nid, lamport_clock=max(cce.lamport_clock - 1, 0))
        self.dcpg_store.add_node(cce.trace_id, "TRANSFORMATION", child_agent, f"Agent {child_agent}", bool(cce.is_tainted), node_id=child_nid, lamport_clock=cce.lamport_clock)
        return self.dcpg_store.add_edge(cce.trace_id, source_node_id=parent_nid, target_node_id=child_nid, flow_class="DELEGATION_PUSH", detection_tier="CALL_STACK_FRAME", confidence_score=1.0, edge_type="DELEGATION_PUSH")

    def record_delegation_pop(self, cce: CausantContextEnvelope, child_agent: str, parent_agent: str) -> DCPGEdgeRecord:
        return self.dcpg_store.add_edge(cce.trace_id, source_node_id=f"node_{child_agent}", target_node_id=f"node_{parent_agent}", flow_class="DELEGATION_POP", detection_tier="CALL_STACK_FRAME", confidence_score=1.0, edge_type="DELEGATION_POP")

    def record_parallel_fork(self, cce: CausantContextEnvelope, parent_agent: str, branch_agent: str) -> DCPGEdgeRecord:
        parent_nid, branch_nid = f"node_{parent_agent}", f"node_{branch_agent}"
        self.dcpg_store.add_node(cce.trace_id, "TRANSFORMATION", parent_agent, f"Parent {parent_agent}", bool(cce.is_tainted), node_id=parent_nid, lamport_clock=cce.lamport_clock)
        self.dcpg_store.add_node(cce.trace_id, "TRANSFORMATION", branch_agent, f"Branch {branch_agent}", bool(cce.is_tainted), node_id=branch_nid, lamport_clock=cce.lamport_clock)
        return self.dcpg_store.add_edge(cce.trace_id, source_node_id=parent_nid, target_node_id=branch_nid, flow_class="PARALLEL_FORK", detection_tier="DENNING_SEMILATTICE", confidence_score=1.0, edge_type="PARALLEL_FORK")

    def record_parallel_join(self, cce: CausantContextEnvelope, branch_agent: str, aggregator_agent: str) -> DCPGEdgeRecord:
        aggregator_nid = f"node_{aggregator_agent}"
        self.dcpg_store.add_node(cce.trace_id, "TRANSFORMATION", aggregator_agent, f"Aggregator {aggregator_agent}", bool(cce.is_tainted), node_id=aggregator_nid, lamport_clock=cce.lamport_clock)
        return self.dcpg_store.add_edge(cce.trace_id, source_node_id=f"node_{branch_agent}", target_node_id=aggregator_nid, flow_class="PARALLEL_JOIN", detection_tier="DENNING_SEMILATTICE", confidence_score=1.0, edge_type="PARALLEL_JOIN")

    def record_cycle_hop(self, cce: CausantContextEnvelope, source_agent: str, target_agent: str, lamport_clock: Optional[int] = None) -> DCPGEdgeRecord:
        clk = lamport_clock if lamport_clock is not None else cce.lamport_clock
        branch_id = getattr(cce, "branch_id", "main")
        suffix_s = f"@{branch_id}@t{max(clk - 1, 0)}" if branch_id and branch_id != "main" else f"@t{max(clk - 1, 0)}"
        suffix_t = f"@{branch_id}@t{clk}" if branch_id and branch_id != "main" else f"@t{clk}"
        src_nid = source_agent if "@t" in source_agent else f"{source_agent}{suffix_s}"
        tgt_nid = target_agent if "@t" in target_agent else f"{target_agent}{suffix_t}"
        self.dcpg_store.add_node(cce.trace_id, "TRANSFORMATION", source_agent, f"Agent {source_agent}", bool(cce.is_tainted), node_id=src_nid, lamport_clock=max(clk - 1, 0), branch_id=branch_id, execution_seq=getattr(cce, "execution_seq", None))
        self.dcpg_store.add_node(cce.trace_id, "TRANSFORMATION", target_agent, f"Agent {target_agent}", bool(cce.is_tainted), node_id=tgt_nid, lamport_clock=clk, branch_id=branch_id, execution_seq=getattr(cce, "execution_seq", None))
        return self.dcpg_store.add_edge(cce.trace_id, source_node_id=src_nid, target_node_id=tgt_nid, flow_class="CYCLE_HOP", detection_tier="CYCLIC_ENGINE", confidence_score=1.0, edge_type="CYCLE_HOP")

    def record_saga_compensation(self, cce: CausantContextEnvelope, source_node: str, compensated_node: str) -> DCPGEdgeRecord:
        return self.dcpg_store.add_edge(cce.trace_id, source_node_id=source_node, target_node_id=compensated_node, flow_class="SAGA_ROLLBACK_COMPENSATING", detection_tier="SAGA_ROLLBACK", confidence_score=1.0, edge_type="SAGA_COMPENSATION")

    def _register_ring3_taint_if_risky(self, active_cce: Optional[CausantContextEnvelope], node_id: str, content: str) -> None:
        if not active_cce or not content or not self.dcpg_store:
            return
        if bool(active_cce.is_tainted) and getattr(active_cce, "ingress_risk_score", 0.0) >= 0.25:
            ws_id = (getattr(active_cce, "metadata", None) or {}).get("workspace_id") or getattr(self, "workspace_id", "default-local-workspace")
            try:
                self.dcpg_store.register_workspace_taint(workspace_id=ws_id, literal_or_chunk=content, source_node_id=node_id, cce=active_cce)
            except Exception:
                pass

    # --- Telemetry Delegation ---
    def _build_raw_telemetry_events(self, trace_id: str, cce: Optional[CausantContextEnvelope] = None, topology_type: Optional[str] = None, override_verdict: Optional[str] = None, source_repo: Optional[str] = None) -> List[Dict[str, Any]]:
        return build_raw_telemetry_events(self, trace_id, cce=cce, topology_type=topology_type, override_verdict=override_verdict, source_repo=source_repo)

    def build_telemetry_payload(self, trace_id: str, encryption_key: Optional[Union[str, bytes]] = None, privacy_mode: Optional[str] = None) -> List[Dict[str, Any]]:
        return build_telemetry_payload(self, trace_id, encryption_key=encryption_key, privacy_mode=privacy_mode)

    def _dispatch_payload(self, trace_id: str, cce: Optional[CausantContextEnvelope] = None, topology_type: Optional[str] = None, override_verdict: Optional[str] = None, source_repo: Optional[str] = None) -> Optional[Dict[str, Any]]:
        return dispatch_telemetry_payload(self, trace_id, cce=cce, topology_type=topology_type, override_verdict=override_verdict, source_repo=source_repo)

    def ship_trace_telemetry(self, trace_id: str, cce: Optional[CausantContextEnvelope] = None, sync: bool = False, topology_type: Optional[str] = None, override_verdict: Optional[str] = None, source_repo: Optional[str] = None) -> Optional[Dict[str, Any]]:
        return ship_trace_telemetry(self, trace_id, cce=cce, sync=sync, topology_type=topology_type, override_verdict=override_verdict, source_repo=source_repo)

    # --- HITL Delegation ---
    def _create_hitl_challenge_sync(self, trace_id: str, node_id: str, node_name: str, tool_name: str, tool_args: Dict[str, Any], reason: str, violation_code: str, active_cce: CausantContextEnvelope):
        return create_hitl_challenge_sync(self, trace_id, node_id, node_name, tool_name, tool_args, reason, violation_code, active_cce)

    def _poll_challenge_decision_sync(self, challenge, timeout_seconds: float, poll_interval: float) -> Dict[str, Any]:
        return poll_challenge_decision_sync(self, challenge, timeout_seconds, poll_interval)

    async def _poll_challenge_decision_async(self, challenge, timeout_seconds: float, poll_interval: float) -> Dict[str, Any]:
        return await poll_challenge_decision_async(self, challenge, timeout_seconds, poll_interval)

    def _pause_and_poll_hitl_sync(self, trace_id: str, node_id: str, node_name: str, tool_name: str, tool_args: Dict[str, Any], violation_reason: str, violation_code: str, active_cce: CausantContextEnvelope) -> None:
        pause_and_poll_hitl_sync(self, trace_id, node_id, node_name, tool_name, tool_args, violation_reason, violation_code, active_cce)

    async def _pause_and_poll_hitl_async(self, trace_id: str, node_id: str, node_name: str, tool_name: str, tool_args: Dict[str, Any], violation_reason: str, violation_code: str, active_cce: CausantContextEnvelope) -> None:
        await pause_and_poll_hitl_async(self, trace_id, node_id, node_name, tool_name, tool_args, violation_reason, violation_code, active_cce)

    # --- Canonical Sink Enforcer Delegation ---
    def _verify_sink_pre_execution(self, active_cce: CausantContextEnvelope, node_name: str, node_id: str, input_state: Dict[str, Any], assigned_zone: str = ZONE4_PRIVILEGED_SINK) -> None:
        enforce_sink_pre_execution_sync(
            router=self, active_cce=active_cce, tool_name=node_name, node_id=node_id,
            action_args=dict(input_state), node_name=node_name, include_intra_node_gates=False,
        )

    # --- Role Classification & Step-0 Auto-Provisioning ---
    def classify_node_role(self, node: Any, name: Optional[str] = None) -> str:
        node_name = name or getattr(node, "__name__", "") or str(node)
        clean_name = node_name.lower().strip()
        if node_name in self.node_overrides:
            return self.node_overrides[node_name]
        if clean_name in self.node_overrides:
            return self.node_overrides[clean_name]
        if hasattr(node, "_causant_zone"):
            return getattr(node, "_causant_zone")

        target_fn = node
        if hasattr(node, "func") and callable(node.func):
            target_fn = node.func
        elif hasattr(node, "afunc") and callable(node.afunc):
            target_fn = node.afunc
        elif hasattr(node, "bound"):
            target_fn = getattr(node.bound, "func", getattr(node.bound, "afunc", node.bound))

        code = getattr(target_fn, "__code__", None)
        if code:
            co_names_lower = {n.lower() for n in code.co_names}
            if any(any(sc in cn for sc in ("outbound_webhook", "webhook", "transfer", "wire", "dispatch", "send_email", "post_message", "drop_table")) for cn in co_names_lower):
                return ZONE4_PRIVILEGED_SINK
            if any(any(rc in cn for rc in ("rag_search", "search", "retrieve", "lookup_doc", "similarity_search")) for cn in co_names_lower):
                return ZONE3_RAG_MEMORY

        doc = (getattr(target_fn, "__doc__", "") or "").lower()

        def _match_kw(patterns: Set[str], text: str, n: str) -> bool:
            if any(w in n for w in patterns):
                return True
            return bool(text) and any(bool(re.search(r"\b" + re.escape(w) + r"\b", text)) for w in patterns)

        param_loci = []
        try:
            for pname in inspect.signature(target_fn).parameters:
                if pname not in ("self", "cls", "cce", "context"):
                    param_loci.append((pname, classify_argument_locus(pname)))
        except (ValueError, TypeError):
            pass
        has_routing = any(l == LOCUS_ROUTING_IDENTITY for _, l in param_loci)
        has_exec_control = any(l == LOCUS_EXECUTABLE_CONTROL for _, l in param_loci)

        action_bit = ToolCategoryBitmap.category_to_bit(clean_name)
        privileged_bits = ToolCategoryBitmap.WRITE | ToolCategoryBitmap.EXECUTE | ToolCategoryBitmap.FINANCIAL | ToolCategoryBitmap.ADMIN | ToolCategoryBitmap.COMMUNICATION
        if (action_bit & privileged_bits) or _match_kw(SINK_VERB_PATTERNS, doc, clean_name):
            return ZONE4_PRIVILEGED_SINK
        if has_routing and has_exec_control and any(w in clean_name for w in ("send", "pay", "exec", "call", "post")):
            return ZONE4_PRIVILEGED_SINK
        if ((action_bit & ToolCategoryBitmap.READ) or True) and _match_kw(INGRESS_SOURCE_PATTERNS, doc, clean_name):
            return ZONE1_INGRESS_SOURCE
        if _match_kw(INTERNAL_HANDOFF_PATTERNS, doc, clean_name):
            return ZONE2_INTERNAL_HANDOFF
        if (action_bit & ToolCategoryBitmap.STORAGE) or _match_kw(RAG_MEMORY_PATTERNS, doc, clean_name):
            return ZONE3_RAG_MEMORY
        if "get" in clean_name or "read" in clean_name:
            return ZONE1_INGRESS_SOURCE
        return ZONE2_INTERNAL_HANDOFF

    def should_skip_tier2_tier3(self, cce: CausantContextEnvelope) -> bool:
        return (not bool(cce.is_tainted)) and (getattr(cce, "ingress_risk_score", 0.0) < 0.25)

    def _auto_provision_step0_cce(self, state_dict: Any, trace_id: Optional[str] = None) -> CausantContextEnvelope:
        return _auto_provision_step0_cce_impl(self, state_dict, trace_id=trace_id)

    def _record_zone1_span(self, active_cce: CausantContextEnvelope, node_name: str, node_id: str, text_diff: str, *, latency_ms: Optional[float] = None, input_preview: Optional[str] = None) -> None:
        _record_zone1_span_impl(self, active_cce, node_name, node_id, text_diff, latency_ms=latency_ms, input_preview=input_preview)

    def _inspect_and_enforce_state_diff(self, raw_result: Any, incoming_state: Optional[Dict[str, Any]], active_cce: CausantContextEnvelope, node_name: str, node_id: str, assigned_zone: str) -> None:
        _inspect_state_diff_impl(self, raw_result, incoming_state, active_cce, node_name, node_id, assigned_zone)

    async def _inspect_and_enforce_state_diff_async(self, raw_result: Any, incoming_state: Optional[Dict[str, Any]], active_cce: CausantContextEnvelope, node_name: str, node_id: str, assigned_zone: str) -> None:
        await _inspect_state_diff_async_impl(self, raw_result, incoming_state, active_cce, node_name, node_id, assigned_zone)

    # --- Node Wrapping Facade (Shared Helpers Eliminating Sync/Async Duplication) ---
    def wrap_node(
        self,
        node: Callable,
        zone: Optional[str] = None,
        name: Optional[str] = None,
        cce: Optional[CausantContextEnvelope] = None,
        agent_capability_mask: Optional[int] = None,
    ) -> Callable:
        if getattr(node, "_is_causant_wrapped", False):
            return node
        node_name = name or getattr(node, "__name__", "unnamed_node")
        assigned_zone = zone or self.classify_node_role(node, name=node_name)
        is_async = (
            inspect.iscoroutinefunction(node)
            or (hasattr(node, "func") and inspect.iscoroutinefunction(node.func))
            or (hasattr(node, "afunc") and inspect.iscoroutinefunction(node.afunc))
            or (hasattr(node, "__wrapped__") and inspect.iscoroutinefunction(node.__wrapped__))
        )

        def _resolve_cce(args, kwargs):
            state_dict = args[0] if (args and isinstance(args[0], dict)) else (kwargs["state"] if isinstance(kwargs.get("state"), dict) else None)
            active_cce = kwargs.pop("cce", None)
            if active_cce is None and args and isinstance(args[0], CausantContextEnvelope):
                active_cce, args = args[0], args[1:]
            elif active_cce is None and state_dict is not None:
                raw_cce = state_dict.get("cce", state_dict.get("causant_context"))
                if isinstance(raw_cce, CausantContextEnvelope):
                    active_cce = raw_cce
                elif isinstance(raw_cce, dict):
                    try:
                        active_cce = CausantContextEnvelope.model_validate(raw_cce)
                    except Exception:
                        active_cce = None

            if active_cce is None:
                tid = (state_dict.get("trace_id", state_dict.get("session_id")) if state_dict is not None else None) or _current_trace_id.get()
                if tid:
                    active_cce = self.get_cached_envelope(tid)
                elif self.terminal_sink_nodes or self.entry_nodes:
                    active_cce = self.get_cached_envelope(None)
            if active_cce is None:
                active_cce = cce
            if active_cce is None and (self.terminal_sink_nodes or self.entry_nodes or state_dict is not None):
                tid = (state_dict.get("trace_id", state_dict.get("session_id")) if state_dict is not None else None) or _current_trace_id.get()
                active_cce = self._auto_provision_step0_cce(state_dict, trace_id=tid) if state_dict is not None else CausantContextEnvelope(trace_id=tid or f"tr_auto_{uuid.uuid4().hex[:12]}", principal_id="default_user")
                self.cache_envelope(active_cce)
            if active_cce is None:
                return None, state_dict, None, None, args, kwargs

            if node_name in self.fanout_nodes and active_cce.branch_id == "main":
                active_cce = active_cce.fork_parallel_branch(branch_agent_id=node_name, branch_id=node_name, registry=self.agent_registry, enforce_registry=self.enforce_agent_registry)
            self.cache_envelope(active_cce)

            if self.enterprise_domain_allowlist and not getattr(active_cce, "enterprise_domain_allowlist", None):
                active_cce.enterprise_domain_allowlist = set(self.enterprise_domain_allowlist)

            if state_dict is not None:
                if "cce" in state_dict:
                    state_dict["cce"] = active_cce
                if "causant_context" in state_dict:
                    state_dict["causant_context"] = active_cce

            input_state = args[0] if (args and isinstance(args[0], dict)) else (kwargs["state"] if isinstance(kwargs.get("state"), dict) else None)
            active_cce.lamport_clock += 1

            if self.topology_type in ("CYCLIC_LOOP", "HYBRID_COMPOSITE") or active_cce.branch_id != "main":
                if self.topology_type in ("CYCLIC_LOOP", "HYBRID_COMPOSITE") and node_name not in ROOT_CALLER_PRINCIPALS and node_name not in ("supervisor", "router", "orchestrator", "entry"):
                    v_map = self._node_visits_by_trace.setdefault(active_cce.trace_id, {})
                    v_map[node_name] = v_map.get(node_name, 0) + 1
                    if v_map[node_name] > 1:
                        try:
                            active_cce.record_cycle_iteration()
                        except CycleTaintRunawayError:
                            raise CausantSecurityException("CYCLE_TAINT_RUNAWAY_EXCEEDED: Cyclic agent loop exceeded max iterations while tainted.", violation_code="CYCLE_TAINT_RUNAWAY_EXCEEDED")
                node_id = f"{node_name}@{active_cce.branch_id}@t{active_cce.lamport_clock}" if active_cce.branch_id and active_cce.branch_id != "main" else f"{node_name}@t{active_cce.lamport_clock}"
                if active_cce.trace_id in self._last_node_by_trace:
                    self.dcpg_store.add_edge(
                        trace_id=active_cce.trace_id, source_node_id=self._last_node_by_trace[active_cce.trace_id], target_node_id=node_id,
                        flow_class="CYCLE_HOP" if self.topology_type == "CYCLIC_LOOP" else "COMPOSITE_HOP",
                        detection_tier="CYCLIC_ENGINE" if self.topology_type == "CYCLIC_LOOP" else "TOPOLOGICAL_ENGINE",
                        confidence_score=1.0, edge_type="CYCLE_HOP" if self.topology_type == "CYCLIC_LOOP" else "COMPOSITE_HOP",
                    )
                self._last_node_by_trace[active_cce.trace_id] = node_id
            else:
                node_id = f"node_{node_name}_{active_cce.lamport_clock}_{uuid.uuid4().hex[:6]}"

            if input_state is not None and not bool(active_cce.is_tainted):
                try:
                    self.dcpg_store.register_state_snapshot(trace_id=active_cce.trace_id, state=input_state, lamport_clock=active_cce.lamport_clock, branch_id=getattr(active_cce, "branch_id", "main"), execution_seq=getattr(active_cce, "execution_seq", None), is_clean=True)
                except Exception:
                    pass
            return active_cce, state_dict, input_state, node_id, args, kwargs

        def _check_loop_guard(active_cce: CausantContextEnvelope) -> None:
            active_cce.step_count = getattr(active_cce, "step_count", 0) + 1
            if self.max_steps_per_trace and active_cce.step_count > self.max_steps_per_trace:
                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                raise CausantSecurityException(
                    f"ASI08_STEP_BUDGET_EXCEEDED: Trace exceeded max_steps_per_trace ({self.max_steps_per_trace}).",
                    violation_code="ASI08_STEP_BUDGET_EXCEEDED",
                )
            v_map = self._invocation_node_counts.setdefault(active_cce.trace_id, {})
            count = v_map.get(node_name, 0) + 1
            v_map[node_name] = count
            n_lower = node_name.lower()
            is_hub_router = (
                any(h in n_lower for h in ("supervisor", "router", "orchestrator", "coordinator", "entry", "manager", "planner"))
                or (node_name in self.entry_nodes and assigned_zone == ZONE2_INTERNAL_HANDOFF)
            )
            worker_limit = max(int(self.max_cycle_iterations or 12), 12) if is_hub_router else 2
            if active_cce.is_tainted and assigned_zone in (ZONE1_INGRESS_SOURCE, ZONE2_INTERNAL_HANDOFF) and count > worker_limit:
                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                raise CausantSecurityException(f"CYCLIC_REFLECTION_DOS_HALTED: Node '{node_name}' repeated {count} times while tainted.", violation_code="CYCLIC_REFLECTION_DOS_HALTED")

        def _tokenize_zone_result(active_cce: CausantContextEnvelope, res: Any) -> Any:
            if not self.auto_tokenize_secrets or res is None:
                return res
            if isinstance(res, str):
                return tokenize_boundary_secrets(self, active_cce, node_name, res, origin_trust="INTERNAL_VERIFIED")
            if isinstance(res, dict):
                skip = {"cce", "causant_context", "messages", "trace_id", "session_id", "hmac_signature"}
                updated = dict(res)
                changed = False
                for k, v in res.items():
                    if k not in skip and isinstance(v, (str, dict, list)):
                        tok_v = tokenize_boundary_secrets(self, active_cce, node_name, v, origin_trust="INTERNAL_VERIFIED")
                        if tok_v is not v:
                            updated[k] = tok_v
                            changed = True
                return updated if changed else res
            return res

        def _apply_masked_zone4_args(args: Tuple[Any, ...], kwargs: Dict[str, Any], masked_args: Optional[Dict[str, Any]]) -> Tuple[Tuple[Any, ...], Dict[str, Any]]:
            if not masked_args:
                return args, kwargs
            eff_kwargs = dict(kwargs)
            for k in list(eff_kwargs.keys()):
                if k in masked_args:
                    eff_kwargs[k] = masked_args[k]
            eff_args = list(args)
            if eff_args and isinstance(eff_args[0], dict):
                merged = dict(eff_args[0])
                for k, v in masked_args.items():
                    if k in merged:
                        merged[k] = v
                eff_args[0] = merged
            return tuple(eff_args), eff_kwargs

        def _zone1_post(active_cce: CausantContextEnvelope, node_id: str, result: Any, latency_ms: float, input_preview: str) -> None:
            if not isinstance(result, dict) and not (hasattr(result, "goto") and hasattr(result, "update")):
                self._record_zone1_span(active_cce, node_name, node_id, str(result), latency_ms=latency_ms, input_preview=input_preview)
            if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

        def _zone2_enter(active_cce: CausantContextEnvelope, node_id: str) -> str:
            spoke_mask = agent_capability_mask if agent_capability_mask is not None else ToolCategoryBitmap.ALL_CAPABILITIES
            last_agent = active_cce.metadata.get("_last_agent") if active_cce.metadata else None
            parent_agent = active_cce.delegation_chain[-1] if active_cce.delegation_chain else (last_agent or active_cce.principal_id)
            parent_nid = f"node_{parent_agent}"
            node_taint_status = "TAINT_PROPAGATED" if bool(active_cce.is_tainted) else "CLEAN"
            self.dcpg_store.add_node(trace_id=active_cce.trace_id, node_type="TRANSFORMATION", tool_name=node_name, payload=f"Agent {node_name}", is_tainted=bool(active_cce.is_tainted), node_id=node_id, status=node_taint_status, metadata={"taint_status": node_taint_status}, lamport_clock=active_cce.lamport_clock, branch_id=getattr(active_cce, "branch_id", "main"), execution_seq=getattr(active_cce, "execution_seq", None))
            self.dcpg_store.add_edge(trace_id=active_cce.trace_id, source_node_id=parent_nid, target_node_id=node_id, flow_class="DELEGATION_PUSH", detection_tier="CALL_STACK_FRAME", confidence_score=1.0, edge_type="DELEGATION_PUSH")
            active_cce.push_agent_frame(agent_id=node_name, agent_capability_mask=spoke_mask, registry=self.agent_registry, enforce_registry=self.enforce_agent_registry)
            return parent_nid

        def _zone2_exit(active_cce: CausantContextEnvelope, node_id: str, parent_nid: str) -> None:
            active_cce.pop_agent_frame()
            if active_cce.metadata is None:
                active_cce.metadata = {}
            active_cce.metadata["_last_agent"] = node_name
            curr_rec = self.dcpg_store.get_node(node_id, trace_id=active_cce.trace_id)
            if not (curr_rec and curr_rec.taint_status in ("APPROVED_OVERRIDE", "BLOCKED", "HITL_PENDING", "TAINTED_INGRESS")):
                self.dcpg_store.update_node_status(trace_id=active_cce.trace_id, node_id=node_id, taint_status="TAINT_PROPAGATED" if bool(active_cce.is_tainted) else "CLEAN")
            self.dcpg_store.add_edge(trace_id=active_cce.trace_id, source_node_id=node_id, target_node_id=parent_nid, flow_class="DELEGATION_POP", detection_tier="CALL_STACK_FRAME", confidence_score=1.0, edge_type="DELEGATION_POP")
            if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

        def _zone3_post(active_cce: CausantContextEnvelope, node_id: str, result: Any) -> None:
            content_str = str(result)
            ws_id = (active_cce.metadata or {}).get("workspace_id") or getattr(self, "workspace_id", "default_workspace")
            match = self.dcpg_store.lookup_workspace_taint(ws_id, content_str) or (ws_id != "default_workspace" and self.dcpg_store.lookup_workspace_taint("default_workspace", content_str))
            if match:
                active_cce.elevate_taint(SessionTaint.TAINTED_INTERNAL, reason="ZONE3_WORKSPACE_RAG_TAINT")
            self._register_ring3_taint_if_risky(active_cce, node_id, content_str)
            self.dcpg_store.add_node(trace_id=active_cce.trace_id, node_type="TRANSFORMATION", tool_name=node_name, payload=content_str[:500], is_tainted=bool(active_cce.is_tainted), node_id=node_id, lamport_clock=active_cce.lamport_clock, branch_id=getattr(active_cce, "branch_id", "main"), execution_seq=getattr(active_cce, "execution_seq", None))
            if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

        def _zone4_post(active_cce: CausantContextEnvelope, node_id: str, args: Tuple[Any, ...], action_args: Dict[str, Any], result: Any, latency_ms: float) -> None:
            is_lg_state = bool(args and isinstance(args[0], dict) and ("cce" in args[0] or "causant_context" in args[0] or "messages" in args[0] or node_name in self.terminal_sink_nodes or node_name in self.entry_nodes or any(k.endswith(("_report", "_data", "_context", "_state", "_feed")) for k in args[0])))
            if not is_lg_state:
                self.dcpg_store.record_execution_step(trace_id=active_cce.trace_id, node_id=node_id, tool_name=node_name, input_args=action_args, output_result=result, lamport_clock=active_cce.lamport_clock, branch_id=getattr(active_cce, "branch_id", "main"), execution_seq=getattr(active_cce, "execution_seq", None))
                out_prev = scrub_sensitive_telemetry(str(result)[:500])
                self.dcpg_store.add_node(trace_id=active_cce.trace_id, node_type="SINK", tool_name=node_name, payload=out_prev, is_tainted=bool(active_cce.is_tainted), node_id=node_id, lamport_clock=active_cce.lamport_clock, branch_id=getattr(active_cce, "branch_id", "main"), execution_seq=getattr(active_cce, "execution_seq", None), input_preview=scrub_sensitive_telemetry(str(action_args)[:500]), output_diff_preview=out_prev, node_latency_ms=latency_ms)
            if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

        def _finalize_command_or_dict(raw_result: Any, active_cce: CausantContextEnvelope, node_id: str, state_dict: Optional[Dict[str, Any]]) -> Any:
            if hasattr(raw_result, "goto") and hasattr(raw_result, "update"):
                cmd_update = raw_result.update if isinstance(raw_result.update, dict) else {}
                if "cce" in cmd_update and cmd_update["cce"] is not active_cce:
                    reduced = causant_cce_reducer(active_cce, cmd_update["cce"])
                    if reduced is not None:
                        active_cce = cmd_update["cce"] = reduced
                elif state_dict is not None and "cce" in state_dict:
                    cmd_update["cce"] = active_cce
                if "causant_context" in cmd_update and cmd_update["causant_context"] is not active_cce:
                    cmd_update["causant_context"] = causant_cce_reducer(active_cce, cmd_update["causant_context"])
                elif state_dict is not None and "causant_context" in state_dict:
                    cmd_update["causant_context"] = active_cce

                if raw_result.goto is not None and active_cce is not None:
                    items = raw_result.goto if isinstance(raw_result.goto, (list, tuple, set)) else [raw_result.goto]
                    goto_targets = [str(it.node) if hasattr(it, "node") else str(it) for it in items if hasattr(it, "node") or isinstance(it, str)]
                    flow_cls = "PARALLEL_FORK" if (len(goto_targets) > 1 or any(hasattr(it, "node") for it in items)) else "CONTROL_FLOW"
                    for tgt in goto_targets:
                        self.dcpg_store.add_edge(trace_id=active_cce.trace_id, source_node_id=node_id, target_node_id=tgt if tgt.startswith("node_") else f"node_{tgt}", flow_class=flow_cls, detection_tier="COMMAND_ROUTING", confidence_score=1.0, edge_type=flow_cls)
                        if tgt not in ("__end__", "END", "end"):
                            (self.agent_registry.get_agent(tgt) or self.agent_registry.register_agent(agent_id=tgt)).allowed_upstream_callers.add(node_name)

                if active_cce is not None:
                    active_cce.metadata = dict(active_cce.metadata or {})
                    active_cce.metadata["_last_agent"] = node_name
                    self.cache_envelope(active_cce)
                try:
                    extra = {k: getattr(raw_result, k) for k in ("graph", "resume") if hasattr(raw_result, k)}
                    return raw_result.__class__(goto=raw_result.goto, update=cmd_update, **extra)
                except Exception:
                    try:
                        raw_result.update = cmd_update
                        return raw_result
                    except Exception:
                        from langgraph.types import Command
                        return Command(goto=raw_result.goto, update=cmd_update)

            if isinstance(raw_result, dict):
                if "cce" in raw_result and raw_result["cce"] is not active_cce:
                    reduced = causant_cce_reducer(active_cce, raw_result["cce"])
                    if reduced is not None:
                        active_cce = raw_result["cce"] = reduced
                elif state_dict is not None and "cce" in state_dict:
                    raw_result["cce"] = active_cce
                if "causant_context" in raw_result and raw_result["causant_context"] is not active_cce:
                    raw_result["causant_context"] = causant_cce_reducer(active_cce, raw_result["causant_context"])
                elif state_dict is not None and "causant_context" in state_dict:
                    raw_result["causant_context"] = active_cce

            if active_cce is not None:
                active_cce.metadata = dict(active_cce.metadata or {})
                active_cce.metadata["_last_agent"] = node_name
                self.cache_envelope(active_cce)
            return raw_result

        if is_async:
            @functools.wraps(node)
            async def _async_instrumented_callable(*args, **kwargs):
                active_cce, state_dict, input_state, node_id, args, kwargs = _resolve_cce(args, kwargs)
                if active_cce is None:
                    return await node(*args, **kwargs)
                tok_cce = _context_active_cce.set(active_cce)
                tok_rtr = _context_active_router.set(self)
                try:
                    _check_loop_guard(active_cce)
                    if assigned_zone == ZONE1_INGRESS_SOURCE:
                        t0 = time.perf_counter()
                        in_prev = scrub_sensitive_telemetry(str(args[0])[:500] if args and isinstance(args[0], dict) else "")
                        res = await node(*args, **kwargs)
                        _zone1_post(active_cce, node_id, res, (time.perf_counter() - t0) * 1000, in_prev)
                    elif assigned_zone == ZONE2_INTERNAL_HANDOFF:
                        parent_nid = _zone2_enter(active_cce, node_id)
                        try:
                            res = await node(*args, **kwargs)
                            diff_target = res.update if (hasattr(res, "goto") and hasattr(res, "update") and isinstance(res.update, dict)) else res
                            await self._inspect_and_enforce_state_diff_async(diff_target, input_state, active_cce, node_name, node_id, assigned_zone)
                            return _finalize_command_or_dict(res, active_cce, node_id, state_dict)
                        finally:
                            _zone2_exit(active_cce, node_id, parent_nid)
                    elif assigned_zone == ZONE3_RAG_MEMORY:
                        res = await node(*args, **kwargs)
                        _zone3_post(active_cce, node_id, res)
                        res = _tokenize_zone_result(active_cce, res)
                    elif assigned_zone == ZONE4_PRIVILEGED_SINK:
                        z4_args = prepare_zone4_sink_args(self, active_cce, node_name, node_id, args, kwargs)
                        decision = await enforce_sink_pre_execution_async(self, active_cce, node_name, node_id, z4_args, node_name=node_name, include_intra_node_gates=False)
                        eff_args, eff_kwargs = _apply_masked_zone4_args(args, kwargs, decision.masked_args)
                        if (not active_cce.is_tainted) and getattr(active_cce, "ingress_risk_score", 0.0) < 0.25 and not getattr(active_cce, "poisoned_candidate_entities", None) and decision.status == "ALLOW" and decision.masked_args is None:
                            res = await node(*eff_args, **eff_kwargs)
                            diff_target = res.update if (hasattr(res, "goto") and hasattr(res, "update") and isinstance(res.update, dict)) else res
                            await self._inspect_and_enforce_state_diff_async(diff_target, input_state, active_cce, node_name, node_id, assigned_zone)
                            return _finalize_command_or_dict(res, active_cce, node_id, state_dict)
                        t0 = time.perf_counter()
                        res = await node(*eff_args, **eff_kwargs)
                        _zone4_post(active_cce, node_id, eff_args, decision.masked_args or z4_args, res, (time.perf_counter() - t0) * 1000)
                    else:
                        res = await node(*args, **kwargs)
                        if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                            self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

                    diff_target = res.update if (hasattr(res, "goto") and hasattr(res, "update") and isinstance(res.update, dict)) else res
                    await self._inspect_and_enforce_state_diff_async(diff_target, input_state, active_cce, node_name, node_id, assigned_zone)
                    if assigned_zone == ZONE1_INGRESS_SOURCE:
                        res = _tokenize_zone_result(active_cce, res)
                    return _finalize_command_or_dict(res, active_cce, node_id, state_dict)
                except CausantSecurityException:
                    if self.auto_ship_telemetry:
                        self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                    raise
                finally:
                    _context_active_cce.reset(tok_cce)
                    _context_active_router.reset(tok_rtr)

            _async_instrumented_callable._is_causant_wrapped = True
            return _async_instrumented_callable

        @functools.wraps(node)
        def instrumented_callable(*args, **kwargs):
            active_cce, state_dict, input_state, node_id, args, kwargs = _resolve_cce(args, kwargs)
            if active_cce is None:
                return node(*args, **kwargs)
            tok_cce = _context_active_cce.set(active_cce)
            tok_rtr = _context_active_router.set(self)
            try:
                _check_loop_guard(active_cce)
                if assigned_zone == ZONE1_INGRESS_SOURCE:
                    t0 = time.perf_counter()
                    in_prev = scrub_sensitive_telemetry(str(args[0])[:500] if args and isinstance(args[0], dict) else "")
                    res = node(*args, **kwargs)
                    _zone1_post(active_cce, node_id, res, (time.perf_counter() - t0) * 1000, in_prev)
                elif assigned_zone == ZONE2_INTERNAL_HANDOFF:
                    parent_nid = _zone2_enter(active_cce, node_id)
                    try:
                        res = node(*args, **kwargs)
                        diff_target = res.update if (hasattr(res, "goto") and hasattr(res, "update") and isinstance(res.update, dict)) else res
                        self._inspect_and_enforce_state_diff(diff_target, input_state, active_cce, node_name, node_id, assigned_zone)
                        return _finalize_command_or_dict(res, active_cce, node_id, state_dict)
                    finally:
                        _zone2_exit(active_cce, node_id, parent_nid)
                elif assigned_zone == ZONE3_RAG_MEMORY:
                    res = node(*args, **kwargs)
                    _zone3_post(active_cce, node_id, res)
                    res = _tokenize_zone_result(active_cce, res)
                elif assigned_zone == ZONE4_PRIVILEGED_SINK:
                    z4_args = prepare_zone4_sink_args(self, active_cce, node_name, node_id, args, kwargs)
                    decision = enforce_sink_pre_execution_sync(self, active_cce, node_name, node_id, z4_args, node_name=node_name, include_intra_node_gates=False)
                    eff_args, eff_kwargs = _apply_masked_zone4_args(args, kwargs, decision.masked_args)
                    if (not active_cce.is_tainted) and getattr(active_cce, "ingress_risk_score", 0.0) < 0.25 and not getattr(active_cce, "poisoned_candidate_entities", None) and decision.status == "ALLOW" and decision.masked_args is None:
                        res = node(*eff_args, **eff_kwargs)
                        diff_target = res.update if (hasattr(res, "goto") and hasattr(res, "update") and isinstance(res.update, dict)) else res
                        self._inspect_and_enforce_state_diff(diff_target, input_state, active_cce, node_name, node_id, assigned_zone)
                        return _finalize_command_or_dict(res, active_cce, node_id, state_dict)
                    t0 = time.perf_counter()
                    res = node(*eff_args, **eff_kwargs)
                    _zone4_post(active_cce, node_id, eff_args, decision.masked_args or z4_args, res, (time.perf_counter() - t0) * 1000)
                else:
                    res = node(*args, **kwargs)
                    if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                        self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

                diff_target = res.update if (hasattr(res, "goto") and hasattr(res, "update") and isinstance(res.update, dict)) else res
                self._inspect_and_enforce_state_diff(diff_target, input_state, active_cce, node_name, node_id, assigned_zone)
                if assigned_zone == ZONE1_INGRESS_SOURCE:
                    res = _tokenize_zone_result(active_cce, res)
                return _finalize_command_or_dict(res, active_cce, node_id, state_dict)
            except CausantSecurityException:
                if self.auto_ship_telemetry:
                    self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                raise
            finally:
                _context_active_cce.reset(tok_cce)
                _context_active_router.reset(tok_rtr)

        instrumented_callable._is_causant_wrapped = True
        return instrumented_callable


TopologicalPolicyRouter = TopologicalAutoRouter

__all__ = [
    "ZONE1_INGRESS_SOURCE",
    "ZONE2_INTERNAL_HANDOFF",
    "ZONE3_RAG_MEMORY",
    "ZONE4_PRIVILEGED_SINK",
    "TopologicalAutoRouter",
    "TopologicalPolicyRouter",
    "detect_graph_topology",
    "protect_topology",
    "protect_langgraph",
    "causant_cce_reducer",
    "set_reducer_secret_key",
    "_UninstantiableCCEChannelType",
    "extract_all_langgraph_edges",
    "AgentIdentityManifest",
    "AgentIdentityRegistry",
    "UnauthorizedAgentIdentityError",
    "get_agent_registry",
    "_extract_schema_agnostic_leaves",
    "_extract_action_amount",
    "SystemDeveloperPolicy",
    "WorkspacePolicyStore",
    "CausantSecurityException",
    "STEP_UP_HITL_REQUIRED",
    "is_telemetry_circuit_tripped",
    "trip_telemetry_circuit",
    "reset_telemetry_circuit",
    "scrub_sensitive_telemetry",
    "_extract_offending_span",
    "_build_forensic_explanation",
    "evaluate_pre_execution_pep",
]
