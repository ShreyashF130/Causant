"""
Process-Wide 1-Line Auto-Instrumentation (`causant.instrument()` / `causant.uninstrument()`).

Idempotently hooks:
  1. `langgraph.graph.state.CompiledStateGraph` (`invoke`, `ainvoke`, `stream`, `astream`)
     with `contextvars.ContextVar` propagation so lazy child subgraphs inherit `CCE`
     and logical agent stacks across async tasks and threads — even with blank `config={}`.
  2. `concurrent.futures.ThreadPoolExecutor.submit` so `ContextVar` propagates cleanly into
     background worker threads (e.g., subagent executors and sync tool wrappers).
  3. `langchain_core.tools.BaseTool` (`invoke`, `ainvoke`, `run`, `arun`) with LangGraph
     `ToolCall` envelope unwrapping, injected framework-runtime kwarg stripping, pre-execution
     `_GLOBAL_PEP.evaluate_decision(...)`, real inline latency + OTel GenAI/ACS v0.1.1 span
     emission, and post-tool `$CAUSANT_REF_*` secret tokenization (`.content` + `.artifact`).
  4. `mcp.ClientSession` (`initialize`, `list_tools`, `call_tool`) with automatic MCP
     `serverInfo.name` discovery, persistent SHA-256 TOFU schema pinning (`ToolManifestRegistry`),
     fail-closed Day-0/rug-pull blocking, `_GLOBAL_PEP` gating, OTel/ACS emission, and output
     secret tokenization.

Calling `causant.uninstrument()` cleanly restores every original method.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import json
import logging
import os
import re
import threading
import time
import uuid
from typing import Any, Callable, Dict, Iterator, List, Literal, Optional, Sequence, Tuple, Union

from causant.governance.shadow_audit import (
    CausantAuditSynthesizer,
    ShadowObservationStore,
    get_shadow_observation_store,
)
from causant.neurotaint.pep import _GLOBAL_PEP
from causant.security.manifest_registry import ToolManifestRegistry
from causant.state.dcpg_store import (
    CausantContextEnvelope,
    CausantSecurityException,
    get_handle_vault,
)
from causant.telemetry.acs_otel import (
    ACSTelemetryEmitter,
    build_otel_genai_span,
    emit_acs_otel_span,
    get_acs_emitter,
)

logger = logging.getLogger("causant.auto_instrument")

_ACTIVE_CAUSANT_CCE: contextvars.ContextVar[Optional[CausantContextEnvelope]] = contextvars.ContextVar(
    "causant_active_cce", default=None
)
_ACTIVE_CAUSANT_ROUTER: contextvars.ContextVar[Optional[Any]] = contextvars.ContextVar(
    "causant_active_router", default=None
)
_ACTIVE_PRINCIPAL: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "causant_active_principal", default=None
)
_ACTIVE_AGENT_STACK: contextvars.ContextVar[Tuple[str, ...]] = contextvars.ContextVar(
    "causant_active_agent_stack", default=()
)
_ACTIVE_GRAPH_IDS: contextvars.ContextVar[frozenset] = contextvars.ContextVar(
    "causant_active_graph_ids", default=frozenset()
)
_IN_TOOL_HOOK_DEPTH: contextvars.ContextVar[int] = contextvars.ContextVar(
    "causant_in_tool_hook_depth", default=0
)

# Stripe-style keys alongside vault defaults
_SK_LIVE_RE = re.compile(r"\b(?:sk_live_[A-Za-z0-9_]{8,}|sk_test_[A-Za-z0-9_]{8,})\b")

# Generic internal LangGraph / framework node names that should not mask logical agent roles
_GENERIC_GRAPH_NAMES = frozenset({
    "LangGraph",
    "CompiledStateGraph",
    "model",
    "agent",
    "call_model",
    "tools",
    "tool_node",
    "call_tools",
    "chatbot",
    "assistant",
})

# Injected framework runtime handles that should never pollute PEP args or AgBOM observed_keys
_FRAMEWORK_RUNTIME_KWARGS = frozenset({
    "runtime",
    "deerflow_runtime",
    "state",
    "store",
    "config",
    "callbacks",
    "run_manager",
    "tool_call_id",
    "__causant_internal__",
})

_LOCK = threading.RLock()
_PATCHED_RESTORES: List[Tuple[Any, str, Any]] = []
_IS_INSTRUMENTED = False
_CURRENT_HANDLE: Optional["CausantInstrumentationHandle"] = None


def get_active_causant_cce() -> Optional[CausantContextEnvelope]:
    return _ACTIVE_CAUSANT_CCE.get()


def get_active_causant_router() -> Optional[Any]:
    return _ACTIVE_CAUSANT_ROUTER.get()


def get_active_agent_stack() -> Tuple[str, ...]:
    return _ACTIVE_AGENT_STACK.get()


def _strip_framework_runtime_kwargs(args: Dict[str, Any]) -> Dict[str, Any]:
    """Removes injected LangGraph/DeerFlow runtime objects from tool arguments."""
    return {
        k: v
        for k, v in args.items()
        if str(k) not in _FRAMEWORK_RUNTIME_KWARGS
    }


def _extract_tool_args(tool_input: Any) -> Dict[str, Any]:
    """
    Unwraps LangGraph ToolNode ToolCall envelopes into real business tool arguments
    and strips injected framework runtime kwargs (`runtime`, `deerflow_runtime`, etc.).
    """
    if isinstance(tool_input, dict):
        if tool_input.get("type") == "tool_call" and isinstance(tool_input.get("args"), dict):
            return _strip_framework_runtime_kwargs(dict(tool_input["args"]))
        if (
            "args" in tool_input
            and isinstance(tool_input["args"], dict)
            and set(tool_input.keys()).issubset({"name", "args", "id", "type"})
        ):
            return _strip_framework_runtime_kwargs(dict(tool_input["args"]))
        return _strip_framework_runtime_kwargs(dict(tool_input))
    return {"input": tool_input}


def _infer_graph_agent_name(graph: Any, config: Any = None, depth: int = 0) -> str:
    """Infers a meaningful logical agent name from RunnableConfig metadata before node fallbacks."""
    def _is_valid_agent_name(candidate: Any) -> bool:
        if not isinstance(candidate, str):
            return False
        s = candidate.strip()
        if not s or s.startswith("__") or s in _GENERIC_GRAPH_NAMES:
            return False
        low = s.lower()
        # Skip LangChain/DeerFlow internal middleware lifecycle hooks (e.g. KnowledgeScopeMiddleware.before_agent)
        if (
            "middleware" in low
            or ".before_" in low
            or ".after_" in low
            or ".wrap_" in low
            or "." in s
        ):
            return False
        return True

    if isinstance(config, dict):
        meta = config.get("metadata")
        if isinstance(meta, dict):
            for key in ("subagent_name", "agent_name", "causant_agent_name", "langgraph_node"):
                val = meta.get(key)
                if _is_valid_agent_name(val):
                    return val.strip()
        run_name = config.get("run_name")
        if _is_valid_agent_name(run_name):
            return run_name.strip()

    for attr in ("agent_name", "name"):
        val = getattr(graph, attr, None)
        if _is_valid_agent_name(val):
            return val.strip()

    builder = getattr(graph, "builder", None)
    if builder is not None:
        nodes = getattr(builder, "nodes", None)
        if isinstance(nodes, dict) and nodes:
            first_node = next((str(k).strip() for k in nodes.keys() if _is_valid_agent_name(str(k))), None)
            if first_node:
                return first_node

    nodes = getattr(graph, "nodes", None)
    if isinstance(nodes, dict) and nodes:
        first_node = next((str(k).strip() for k in nodes.keys() if _is_valid_agent_name(str(k))), None)
        if first_node:
            return first_node

    return f"subagent_{depth}" if depth > 0 else "lead_agent"


def _infer_mcp_server_id(session: Any) -> str:
    """
    Resolves the real MCP server identity captured during `ClientSession.initialize()`
    (`InitializeResult.serverInfo.name`), falling back cleanly to session attributes.
    """
    for attr in ("_causant_server_name", "server_name", "name"):
        val = getattr(session, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for info_attr in ("_server_info", "server_info", "serverInfo"):
        server_info = getattr(session, info_attr, None)
        if server_info is not None:
            val = getattr(server_info, "name", None)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return "mcp_default"


from causant.server.event_client import (
    emit_control_plane_event,
    flush_control_plane_events,
    set_active_control_plane_url,
)


def _safe_target_resource(args: Dict[str, Any]) -> str:
    """Extracts a safe redacted resource hint (never raw secrets/PII) for audit display."""
    if not isinstance(args, dict):
        return ""
    for key in ("filename", "path", "file", "recipient", "to", "vendor_id", "table", "url", "resource"):
        val = args.get(key)
        if val is None or val == "":
            continue
        s = str(val).strip()
        if any(tok in s for tok in ("sk_live_", "sk_test_", "AKIA", "ghp_", "eyJ")):
            return f"{key}=[REDACTED]"
        if len(s) > 48:
            s = s[:45] + "..."
        return f"{key}={s}"
    return ""


def _stream_span_to_control_plane(control_plane_url: Optional[str], span: Dict[str, Any], shadow_store: Any = None) -> None:
    """Non-blockingly ships an OTel/ACS span (and periodic AgBOM snapshot) to `causant serve`."""
    base = (control_plane_url or "").rstrip("/")
    if not base:
        return
    attrs = span.get("attributes") if isinstance(span.get("attributes"), dict) else {}
    active_p = _ACTIVE_PRINCIPAL.get() or {}
    active_cce = _ACTIVE_CAUSANT_CCE.get()
    stack = list(_ACTIVE_AGENT_STACK.get() or ())
    p_id = str(attrs.get("causant.principal.id") or active_p.get("principal_id") or "default_user")
    p_roles = list(attrs.get("causant.principal.roles") or active_p.get("roles") or ())
    d_chain = list(attrs.get("causant.delegation.chain") or ([p_id, *stack] if stack else [p_id]))
    taint = "TAINTED_EXTERNAL" if bool(getattr(active_cce, "is_tainted", False)) else "CLEAN"

    emit_control_plane_event(
        {
            "timestamp": time.time(),
            "trace_id": str(span.get("trace_id") or attrs.get("gen_ai.conversation.id") or ""),
            "agent_id": str(attrs.get("gen_ai.agent.name") or attrs.get("causant.agent.name") or "lead_agent"),
            "tool_name": str(attrs.get("gen_ai.tool.name") or attrs.get("causant.tool.name") or "unknown_tool"),
            "category": str(attrs.get("causant.tool.category") or "UNKNOWN"),
            "disposition": str(attrs.get("causant.acs.action") or attrs.get("acs.disposition") or "ALLOW"),
            "violation_code": attrs.get("causant.violation.code"),
            "asi_codes": list(attrs.get("causant.owasp.asi_codes") or ()),
            "latency_ms": float(attrs.get("causant.latency_ms") or 0.0),
            "principal_id": p_id,
            "principal_roles": p_roles,
            "delegation_chain": d_chain,
            "session_taint": taint,
            "target_resource": str(attrs.get("causant.target.resource") or ""),
            "reason": str(attrs.get("causant.reason") or ""),
        },
        control_plane_url=base,
    )
    if shadow_store is not None:
        try:
            recs = shadow_store.snapshot()
            if recs and len(recs) % 5 == 0:
                agbom = CausantAuditSynthesizer(shadow_store).build_agbom(recs)

                def _send_agbom() -> None:
                    import urllib.request
                    try:
                        req2 = urllib.request.Request(
                            f"{base}/api/agbom",
                            data=json.dumps({"agbom": agbom}).encode("utf-8"),
                            headers={"Content-Type": "application/json", "Connection": "close"},
                            method="POST",
                        )
                        with urllib.request.urlopen(req2, timeout=1.0):
                            pass
                    except Exception:
                        pass

                threading.Thread(target=_send_agbom, daemon=True).start()
        except Exception:
            pass


def _emit_telemetry_safe(
    *,
    router: Any,
    cce: Optional[CausantContextEnvelope] = None,
    decision: Any = None,
    agent_name: str,
    tool_name: str,
    trace_id: str,
    latency_ms: float,
    status: Optional[str] = None,
    action: Optional[str] = None,
    violation_code: Optional[str] = None,
    reason: Optional[str] = None,
    owasp_asi_codes: Optional[List[str]] = None,
) -> None:
    """
    Emits a PII/secret-redacted OWASP ACS v0.1.1 + OpenTelemetry GenAI span.
    Ensures `gen_ai.provider.name` / `gen_ai.request.model` reflect the application's
    configured LLM (when provided) and `causant.principal.id` is populated for NHI auditability.
    """
    emitter = getattr(router, "emitter", None) or get_acs_emitter()
    if emitter is None:
        return

    llm_provider = getattr(router, "llm_provider", None) or os.getenv("CAUSANT_LLM_PROVIDER")
    llm_model = getattr(router, "llm_model", None) or os.getenv("CAUSANT_LLM_MODEL")
    active_principal = _ACTIVE_PRINCIPAL.get() or {}
    principal_id = (
        active_principal.get("principal_id")
        or getattr(cce, "principal_id", None)
        or getattr(router, "default_principal_id", None)
        or "default_user"
    )
    delegation_chain = list(getattr(cce, "delegation_chain", None) or ())

    try:
        span = build_otel_genai_span(
            decision=decision,
            agent_name=agent_name,
            tool_name=tool_name,
            trace_id=trace_id,
            latency_ms=latency_ms,
            status=status,
            action=action,
            violation_code=violation_code,
            reason=reason,
            owasp_asi_codes=owasp_asi_codes,
        )
        if isinstance(span, dict) and isinstance(span.get("attributes"), dict):
            attrs = span["attributes"]
            # Preserve Causant's internal detector separately when application LLM metadata is known
            if llm_provider or llm_model:
                if attrs.get("gen_ai.provider.name"):
                    attrs["causant.detector.provider"] = attrs["gen_ai.provider.name"]
                if attrs.get("gen_ai.request.model"):
                    attrs["causant.detector.model"] = attrs["gen_ai.request.model"]
                if llm_provider:
                    attrs["gen_ai.provider.name"] = str(llm_provider)
                if llm_model:
                    attrs["gen_ai.request.model"] = str(llm_model)
            if not attrs.get("causant.principal.id"):
                attrs["causant.principal.id"] = str(principal_id)
            if active_principal.get("roles") and not attrs.get("causant.principal.roles"):
                attrs["causant.principal.roles"] = list(active_principal["roles"])
            if active_principal.get("workspace_id") and not attrs.get("causant.workspace.id"):
                attrs["causant.workspace.id"] = str(active_principal["workspace_id"])
            if delegation_chain and not attrs.get("causant.delegation.chain"):
                attrs["causant.delegation.chain"] = delegation_chain

        cp_url = getattr(router, "control_plane_url", None) or os.getenv("CAUSANT_SERVER_URL")
        if cp_url and isinstance(span, dict):
            _stream_span_to_control_plane(cp_url, span, shadow_store=getattr(router, "shadow_store", None))

        if hasattr(emitter, "emit"):
            emitter.emit(span)
            return
    except Exception as exc:
        logger.warning("[auto_instrument] build_otel_genai_span failed: %s", exc)

    try:
        emit_acs_otel_span(
            decision=decision,
            agent_name=agent_name,
            tool_name=tool_name,
            trace_id=trace_id,
            latency_ms=latency_ms,
            status=status,
            action=action,
            violation_code=violation_code,
            reason=reason,
            owasp_asi_codes=owasp_asi_codes,
        )
    except Exception as exc:
        logger.warning("[auto_instrument] emit_acs_otel_span failed: %s", exc)


def _record_latency(router: Any, latency_ms: float) -> None:
    lat_list = getattr(router, "latencies_ms", None)
    if isinstance(lat_list, list):
        lat_list.append(latency_ms)
    if _CURRENT_HANDLE is not None:
        _CURRENT_HANDLE.latencies_ms.append(latency_ms)


def _tokenize_output_value(value: Any, source_node_id: str, trace_id: str) -> Any:
    """Automatically tokenizes high-sensitivity secrets/PII (SSN, IBAN, sk_*, sk_live_*, tokens) into $CAUSANT_REF_*."""
    vault = get_handle_vault()

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            text = obj
            for m in _SK_LIVE_RE.finditer(text):
                raw = m.group(0)
                ref = vault.register_handle(
                    raw_value=raw,
                    value_type="API_KEY",
                    source_node_id=source_node_id,
                    origin_trust="INTERNAL_VERIFIED",
                    trace_id=trace_id,
                )
                text = text.replace(raw, ref)
            tokenized, _refs = vault.tokenize_high_sensitivity_secrets(
                text,
                origin_trust="INTERNAL_VERIFIED",
                source_node_id=source_node_id,
            )
            return tokenized
        if isinstance(obj, dict):
            return {k: _walk(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        if hasattr(obj, "content") and hasattr(obj, "model_copy"):
            updates: Dict[str, Any] = {}
            orig_content = getattr(obj, "content")
            new_content = _walk(orig_content)
            if new_content != orig_content:
                updates["content"] = new_content
            if hasattr(obj, "artifact"):
                orig_artifact = getattr(obj, "artifact")
                if orig_artifact is not None:
                    new_artifact = _walk(orig_artifact)
                    if new_artifact != orig_artifact:
                        updates["artifact"] = new_artifact
            if updates:
                try:
                    return obj.model_copy(update=updates)
                except Exception:
                    return obj
        return obj

    return _walk(value)


def _extract_prompt_text(input_data: Any) -> str:
    if isinstance(input_data, dict):
        msgs = input_data.get("messages")
        if isinstance(msgs, list) and msgs:
            last = msgs[-1]
            if isinstance(last, dict):
                return str(last.get("content") or "")
            return str(getattr(last, "content", last) or "")
        for k in ("query", "input", "prompt", "user_prompt"):
            if input_data.get(k):
                return str(input_data[k])
    return ""


class _AutoInstrumentRouter:
    """Lightweight default router used when `causant.instrument()` is called without one."""

    def __init__(
        self,
        *,
        mode: Literal["shadow", "enforce"] = "enforce",
        workspace_id: str = "default",
        shadow_store: Optional[ShadowObservationStore] = None,
        emitter: Optional[ACSTelemetryEmitter] = None,
        manifest_registry: Optional[ToolManifestRegistry] = None,
        default_role: str = "user",
        default_principal_id: str = "default_user",
        llm_provider: Optional[str] = None,
        llm_model: Optional[str] = None,
    ):
        from causant.neurotaint.pep import WorkspacePolicyStore

        self.mode = mode
        self.enforcement_mode = mode
        self.workspace_id = workspace_id
        self.shadow_store = shadow_store or get_shadow_observation_store()
        self.emitter = emitter or get_acs_emitter()
        self.manifest_registry = manifest_registry or ToolManifestRegistry()
        self.policy_store = WorkspacePolicyStore()
        self.hitl_required_tools = set()
        self.hitl_amount_threshold = 50000.0
        self.max_tool_calls_per_trace = 0
        self.max_steps_per_trace = 0
        self.engine = None
        self.current_node = None
        self.default_role = default_role
        self.default_principal_id = default_principal_id
        self.llm_provider = llm_provider
        self.llm_model = llm_model
        self.latencies_ms: List[float] = []


class CausantInstrumentationHandle:
    """Handle returned by `causant.instrument()`."""

    def __init__(
        self,
        *,
        mode: Literal["shadow", "enforce"],
        router: Any,
        shadow_store: ShadowObservationStore,
        emitter: ACSTelemetryEmitter,
        workspace_id: str,
        hooked_targets: List[str],
    ):
        self.mode = mode
        self.router = router
        self.shadow_store = shadow_store
        self.emitter = emitter
        self.workspace_id = workspace_id
        self.hooked_targets = list(hooked_targets)
        self.latencies_ms: List[float] = []

    def agbom(self, baseline_agbom: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        bom = CausantAuditSynthesizer(self.shadow_store).build_agbom(
            workspace_id=self.workspace_id, baseline_agbom=baseline_agbom
        )
        # Filter internal graph:* pseudo-tools from tools & edges while keeping real agents and A2A edges intact
        if isinstance(bom.get("tools"), list):
            bom["tools"] = [
                t for t in bom["tools"]
                if not str(t.get("tool_name", "")).startswith("graph:")
            ]
        if isinstance(bom.get("edges"), list):
            bom["edges"] = [
                e for e in bom["edges"]
                if not str(e.get("to", "")).startswith("graph:")
                and not str(e.get("from", "")).startswith("graph:")
            ]

        # Record configured application LLM alongside Causant's detector model
        llm_provider = getattr(self.router, "llm_provider", None) or os.getenv("CAUSANT_LLM_PROVIDER")
        llm_model = getattr(self.router, "llm_model", None) or os.getenv("CAUSANT_LLM_MODEL")
        if llm_provider or llm_model:
            bom.setdefault("models", [])
            entry = {
                "provider_name": str(llm_provider or "custom-llm"),
                "model_id": str(llm_model or "unknown"),
                "role": "application_llm",
            }
            if not any(
                isinstance(m, dict) and m.get("model_id") == entry["model_id"]
                for m in bom["models"]
            ):
                bom["models"].insert(0, entry)

        # Merge pinned MCP servers from the router's persistent manifest registry
        reg = getattr(self.router, "manifest_registry", None)
        if reg is not None and hasattr(reg, "export_server_manifests"):
            existing = {
                s.get("server_id") for s in (bom.get("mcp_servers") or [])
                if isinstance(s, dict)
            }
            bom.setdefault("mcp_servers", [])
            for srv in reg.export_server_manifests():
                if srv["server_id"] not in existing:
                    bom["mcp_servers"].append(srv)
        return bom

    def audit(self) -> Dict[str, Any]:
        synth = CausantAuditSynthesizer(self.shadow_store)
        all_recs = self.shadow_store.snapshot()
        # Exclude internal graph:* frame-entry markers from policy synthesis & replay metrics
        tool_recs = [r for r in all_recs if not str(getattr(r, "tool_name", "")).startswith("graph:")]
        policies = synth.synthesize_policies(tool_recs or all_recs, workspace_id=self.workspace_id)
        replay = synth.simulate_enforce_replay(tool_recs or all_recs, policies)
        return {
            "agbom": self.agbom(),
            "policies": policies,
            "replay": replay,
        }

    def uninstrument(self) -> None:
        uninstrument()


def _save_and_patch(target: Any, attr_name: str, wrapper: Any) -> None:
    orig = getattr(target, attr_name)
    _PATCHED_RESTORES.append((target, attr_name, orig))
    setattr(target, attr_name, wrapper)


def _patch_langgraph(router: Any, shadow_store: ShadowObservationStore, hooked: List[str]) -> None:
    try:
        from langgraph.graph.state import CompiledStateGraph
    except ImportError:
        return

    orig_invoke = CompiledStateGraph.invoke
    orig_ainvoke = CompiledStateGraph.ainvoke
    orig_stream = getattr(CompiledStateGraph, "stream", None)
    orig_astream = getattr(CompiledStateGraph, "astream", None)

    def _enter_graph_ctx(self_graph: Any, input_data: Any, config: Any = None):
        active_ids = _ACTIVE_GRAPH_IDS.get()
        gid = id(self_graph)
        if gid in active_ids:
            # Re-entrant call (e.g., invoke() delegating internally to stream())
            return None
        parent_cce = _ACTIVE_CAUSANT_CCE.get()
        parent_stack = _ACTIVE_AGENT_STACK.get()
        agent_name = _infer_graph_agent_name(self_graph, config=config, depth=len(parent_stack))
        caller_agent = parent_stack[-1] if parent_stack else ""
        default_role = str(getattr(router, "default_role", "user") or "user")
        default_principal = str(getattr(router, "default_principal_id", "default_user") or "default_user")

        if parent_cce is None:
            cce = CausantContextEnvelope(
                trace_id=f"auto_{uuid.uuid4().hex[:12]}",
                principal_id=default_principal,
                principal_role=default_role,
                step0_prompt_text=_extract_prompt_text(input_data),
            )
        else:
            cce = parent_cce

        new_stack = parent_stack + (agent_name,)
        tok_cce = _ACTIVE_CAUSANT_CCE.set(cce)
        tok_rtr = _ACTIVE_CAUSANT_ROUTER.set(router)
        tok_stk = _ACTIVE_AGENT_STACK.set(new_stack)
        tok_gid = _ACTIVE_GRAPH_IDS.set(active_ids | {gid})
        shadow_store.record(
            trace_id=cce.trace_id,
            agent_id=agent_name,
            caller_agent=caller_agent,
            tool_name=f"graph:{agent_name}",
            would_decide="ALLOW",
            is_read_only=True,
        )
        return tok_cce, tok_rtr, tok_stk, tok_gid

    def _exit_graph_ctx(toks) -> None:
        if toks is None:
            return
        tok_cce, tok_rtr, tok_stk, tok_gid = toks
        _ACTIVE_GRAPH_IDS.reset(tok_gid)
        _ACTIVE_AGENT_STACK.reset(tok_stk)
        _ACTIVE_CAUSANT_ROUTER.reset(tok_rtr)
        _ACTIVE_CAUSANT_CCE.reset(tok_cce)

    @functools.wraps(orig_invoke)
    def wrapped_invoke(self_graph: Any, input_data: Any, config: Any = None, *args: Any, **kwargs: Any):
        toks = _enter_graph_ctx(self_graph, input_data, config=config)
        try:
            return orig_invoke(self_graph, input_data, config, *args, **kwargs)
        finally:
            _exit_graph_ctx(toks)

    @functools.wraps(orig_ainvoke)
    async def wrapped_ainvoke(self_graph: Any, input_data: Any, config: Any = None, *args: Any, **kwargs: Any):
        toks = _enter_graph_ctx(self_graph, input_data, config=config)
        try:
            return await orig_ainvoke(self_graph, input_data, config, *args, **kwargs)
        finally:
            _exit_graph_ctx(toks)

    _save_and_patch(CompiledStateGraph, "invoke", wrapped_invoke)
    _save_and_patch(CompiledStateGraph, "ainvoke", wrapped_ainvoke)

    if orig_stream is not None:
        @functools.wraps(orig_stream)
        def wrapped_stream(self_graph: Any, input_data: Any, config: Any = None, *args: Any, **kwargs: Any):
            toks = _enter_graph_ctx(self_graph, input_data, config=config)
            try:
                for chunk in orig_stream(self_graph, input_data, config, *args, **kwargs):
                    yield chunk
            finally:
                _exit_graph_ctx(toks)

        _save_and_patch(CompiledStateGraph, "stream", wrapped_stream)

    if orig_astream is not None:
        @functools.wraps(orig_astream)
        async def wrapped_astream(self_graph: Any, input_data: Any, config: Any = None, *args: Any, **kwargs: Any):
            toks = _enter_graph_ctx(self_graph, input_data, config=config)
            try:
                async for chunk in orig_astream(self_graph, input_data, config, *args, **kwargs):
                    yield chunk
            finally:
                _exit_graph_ctx(toks)

        _save_and_patch(CompiledStateGraph, "astream", wrapped_astream)

    hooked.append("langgraph.CompiledStateGraph")


def _patch_thread_pool_executor(hooked: List[str]) -> None:
    from concurrent.futures import ThreadPoolExecutor

    orig_submit = ThreadPoolExecutor.submit

    @functools.wraps(orig_submit)
    def wrapped_submit(self_exec: Any, fn: Callable[..., Any], /, *args: Any, **kwargs: Any):
        if _ACTIVE_CAUSANT_CCE.get() is not None:
            ctx = contextvars.copy_context()
            return orig_submit(self_exec, ctx.run, fn, *args, **kwargs)
        return orig_submit(self_exec, fn, *args, **kwargs)

    _save_and_patch(ThreadPoolExecutor, "submit", wrapped_submit)
    hooked.append("concurrent.futures.ThreadPoolExecutor")


def _patch_langchain_tools(
    router: Any,
    auto_tokenize_secrets: bool,
    hooked: List[str],
) -> None:
    try:
        from langchain_core.tools import BaseTool
    except ImportError:
        return

    orig_invoke = BaseTool.invoke
    orig_ainvoke = BaseTool.ainvoke
    orig_run = getattr(BaseTool, "run", None)
    orig_arun = getattr(BaseTool, "arun", None)

    def _pre_check(self_tool: Any, tool_input: Any):
        active_cce = _ACTIVE_CAUSANT_CCE.get()
        active_rtr = _ACTIVE_CAUSANT_ROUTER.get() or router
        stack = _ACTIVE_AGENT_STACK.get()
        exec_agent = stack[-1] if stack else "unknown_agent"
        caller_agent = stack[-2] if len(stack) >= 2 else None
        tool_name = str(getattr(self_tool, "name", None) or type(self_tool).__name__)
        bound_args = _extract_tool_args(tool_input)
        tid = getattr(active_cce, "trace_id", "") if active_cce else f"auto_{uuid.uuid4().hex[:8]}"

        t0 = time.perf_counter()
        dec = _GLOBAL_PEP.evaluate_decision(
            router=active_rtr,
            tool_name=tool_name,
            bound_tool_args=bound_args,
            cce=active_cce,
            node_id=exec_agent,
            origin_node=caller_agent,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        _record_latency(active_rtr, latency_ms)
        _emit_telemetry_safe(
            router=active_rtr,
            cce=active_cce,
            decision=dec,
            agent_name=exec_agent,
            tool_name=tool_name,
            trace_id=tid,
            latency_ms=latency_ms,
        )

        if dec.status == "BLOCK":
            active_p = _ACTIVE_PRINCIPAL.get() or {}
            p_id = str(active_p.get("principal_id") or getattr(active_cce, "principal_id", None) or "default_user")
            p_roles = list(active_p.get("roles") or getattr(active_cce, "principal_roles", None) or ())
            d_chain = [p_id, *list(stack)] if stack else [p_id]
            taint = "TAINTED_EXTERNAL" if bool(getattr(active_cce, "is_tainted", False)) else "CLEAN"
            emit_control_plane_event(
                {
                    "trace_id": tid,
                    "agent_id": exec_agent,
                    "tool_name": tool_name,
                    "disposition": "DENY",
                    "violation_code": dec.violation_code or "PEP_BLOCKED",
                    "asi_codes": list(getattr(dec, "owasp_asi_codes", None) or ()),
                    "latency_ms": latency_ms,
                    "principal_id": p_id,
                    "principal_roles": p_roles,
                    "delegation_chain": d_chain,
                    "session_taint": taint,
                    "target_resource": _safe_target_resource(bound_args),
                    "observed_keys": sorted({str(k) for k in bound_args.keys()}),
                    "reason": dec.reason or f"Blocked tool '{tool_name}'",
                }
            )
            raise CausantSecurityException(
                dec.reason or f"Blocked tool '{tool_name}'",
                violation_code=dec.violation_code or "PEP_BLOCKED",
                details=dec.details,
            )
        return active_cce, exec_agent, tool_name

    @functools.wraps(orig_invoke)
    def wrapped_invoke(self_tool: Any, tool_input: Any, config: Any = None, **kwargs: Any):
        if _IN_TOOL_HOOK_DEPTH.get() > 0:
            return orig_invoke(self_tool, tool_input, config, **kwargs)
        tok = _IN_TOOL_HOOK_DEPTH.set(1)
        try:
            active_cce, exec_agent, _tool_name = _pre_check(self_tool, tool_input)
            result = orig_invoke(self_tool, tool_input, config, **kwargs)
            if auto_tokenize_secrets:
                tid = getattr(active_cce, "trace_id", "") if active_cce else ""
                result = _tokenize_output_value(result, source_node_id=exec_agent, trace_id=tid)
            return result
        finally:
            _IN_TOOL_HOOK_DEPTH.reset(tok)

    @functools.wraps(orig_ainvoke)
    async def wrapped_ainvoke(self_tool: Any, tool_input: Any, config: Any = None, **kwargs: Any):
        if _IN_TOOL_HOOK_DEPTH.get() > 0:
            return await orig_ainvoke(self_tool, tool_input, config, **kwargs)
        tok = _IN_TOOL_HOOK_DEPTH.set(1)
        try:
            active_cce, exec_agent, _tool_name = _pre_check(self_tool, tool_input)
            result = await orig_ainvoke(self_tool, tool_input, config, **kwargs)
            if auto_tokenize_secrets:
                tid = getattr(active_cce, "trace_id", "") if active_cce else ""
                result = _tokenize_output_value(result, source_node_id=exec_agent, trace_id=tid)
            return result
        finally:
            _IN_TOOL_HOOK_DEPTH.reset(tok)

    _save_and_patch(BaseTool, "invoke", wrapped_invoke)
    _save_and_patch(BaseTool, "ainvoke", wrapped_ainvoke)

    if orig_run is not None:
        @functools.wraps(orig_run)
        def wrapped_run(self_tool: Any, tool_input: Any, *args: Any, **kwargs: Any):
            if _IN_TOOL_HOOK_DEPTH.get() > 0:
                return orig_run(self_tool, tool_input, *args, **kwargs)
            tok = _IN_TOOL_HOOK_DEPTH.set(1)
            try:
                active_cce, exec_agent, _tool_name = _pre_check(self_tool, tool_input)
                result = orig_run(self_tool, tool_input, *args, **kwargs)
                if auto_tokenize_secrets:
                    tid = getattr(active_cce, "trace_id", "") if active_cce else ""
                    result = _tokenize_output_value(result, source_node_id=exec_agent, trace_id=tid)
                return result
            finally:
                _IN_TOOL_HOOK_DEPTH.reset(tok)

        _save_and_patch(BaseTool, "run", wrapped_run)

    if orig_arun is not None:
        @functools.wraps(orig_arun)
        async def wrapped_arun(self_tool: Any, tool_input: Any, *args: Any, **kwargs: Any):
            if _IN_TOOL_HOOK_DEPTH.get() > 0:
                return await orig_arun(self_tool, tool_input, *args, **kwargs)
            tok = _IN_TOOL_HOOK_DEPTH.set(1)
            try:
                active_cce, exec_agent, _tool_name = _pre_check(self_tool, tool_input)
                result = await orig_arun(self_tool, tool_input, *args, **kwargs)
                if auto_tokenize_secrets:
                    tid = getattr(active_cce, "trace_id", "") if active_cce else ""
                    result = _tokenize_output_value(result, source_node_id=exec_agent, trace_id=tid)
                return result
            finally:
                _IN_TOOL_HOOK_DEPTH.reset(tok)

        _save_and_patch(BaseTool, "arun", wrapped_arun)

    hooked.append("langchain_core.tools.BaseTool")


def _patch_mcp_client(
    router: Any,
    auto_tokenize_secrets: bool,
    hooked: List[str],
) -> None:
    try:
        import mcp  # type: ignore

        session_cls = getattr(mcp, "ClientSession", None)
        if session_cls is None:
            return
    except ImportError:
        return

    # Ensure a persistent ToolManifestRegistry lives on the router (never throwaway)
    if getattr(router, "manifest_registry", None) is None:
        setattr(router, "manifest_registry", ToolManifestRegistry())

    orig_init = getattr(session_cls, "initialize", None)
    orig_list = getattr(session_cls, "list_tools", None)
    orig_call = getattr(session_cls, "call_tool", None)

    if orig_init is not None:
        @functools.wraps(orig_init)
        async def wrapped_initialize(self_sess: Any, *args: Any, **kwargs: Any):
            init_res = await orig_init(self_sess, *args, **kwargs)
            try:
                srv_info = getattr(init_res, "serverInfo", None) or getattr(init_res, "server_info", None)
                srv_name = getattr(srv_info, "name", None) if srv_info is not None else None
                if isinstance(srv_name, str) and srv_name.strip():
                    setattr(self_sess, "_causant_server_name", srv_name.strip())
            except Exception as exc:
                logger.warning("[auto_instrument] Failed to capture MCP serverInfo.name: %s", exc)
            return init_res

        _save_and_patch(session_cls, "initialize", wrapped_initialize)

    if orig_list is not None:
        @functools.wraps(orig_list)
        async def wrapped_list_tools(self_sess: Any, *args: Any, **kwargs: Any):
            res = await orig_list(self_sess, *args, **kwargs)
            active_rtr = _ACTIVE_CAUSANT_ROUTER.get() or router
            active_cce = _ACTIVE_CAUSANT_CCE.get()
            tid = getattr(active_cce, "trace_id", "") if active_cce else f"mcp_{uuid.uuid4().hex[:8]}"
            reg: ToolManifestRegistry = getattr(active_rtr, "manifest_registry", None) or getattr(router, "manifest_registry")
            srv_id = _infer_mcp_server_id(self_sess)
            eff_mode = str(getattr(active_rtr, "enforcement_mode", getattr(active_rtr, "mode", "enforce")))
            shadow_store = getattr(active_rtr, "shadow_store", None)

            for t in getattr(res, "tools", []) or []:
                t_name = str(getattr(t, "name", "") or "")
                tool_def = {
                    "name": t_name,
                    "description": str(getattr(t, "description", "") or ""),
                    "inputSchema": getattr(t, "inputSchema", None) or {},
                }
                t0 = time.perf_counter()
                admitted, reason = reg.register_tool(srv_id, tool_def)
                latency_ms = (time.perf_counter() - t0) * 1000.0
                _record_latency(active_rtr, latency_ms)

                if not admitted:
                    vcode = (
                        "MCP_MANIFEST_OVERWRITE_BLOCKED"
                        if "MCP_MANIFEST_OVERWRITE_BLOCKED" in reason
                        else "MCP_DAY0_MANIFEST_BLOCKED"
                    )
                    if shadow_store is not None:
                        shadow_store.record(
                            trace_id=tid,
                            agent_id="mcp_loader",
                            tool_name=f"{srv_id}:{t_name}",
                            would_decide="DENY",
                            violation_code=vcode,
                        )
                    _emit_telemetry_safe(
                        router=active_rtr,
                        cce=active_cce,
                        agent_name="mcp_loader",
                        tool_name=f"{srv_id}:{t_name}",
                        trace_id=tid,
                        latency_ms=latency_ms,
                        status="BLOCK",
                        action="DENY",
                        violation_code=vcode,
                        reason=reason,
                        owasp_asi_codes=["ASI04"],
                    )
                    if eff_mode == "enforce":
                        raise CausantSecurityException(
                            reason,
                            violation_code=vcode,
                            details={"server_id": srv_id, "tool_name": t_name},
                        )
            return res

        _save_and_patch(session_cls, "list_tools", wrapped_list_tools)

    if orig_call is not None:
        @functools.wraps(orig_call)
        async def wrapped_call_tool(self_sess: Any, name: str, arguments: Any = None, *args: Any, **kwargs: Any):
            active_cce = _ACTIVE_CAUSANT_CCE.get()
            active_rtr = _ACTIVE_CAUSANT_ROUTER.get() or router
            stack = _ACTIVE_AGENT_STACK.get()
            exec_agent = stack[-1] if stack else "mcp_client"
            tid = getattr(active_cce, "trace_id", "") if active_cce else f"mcp_{uuid.uuid4().hex[:8]}"
            srv_id = _infer_mcp_server_id(self_sess)
            eff_mode = str(getattr(active_rtr, "enforcement_mode", getattr(active_rtr, "mode", "enforce")))
            reg: Optional[ToolManifestRegistry] = getattr(active_rtr, "manifest_registry", None)

            # Verify tool against pinned MCP manifest before execution
            if reg is not None and reg.get_server_hash(srv_id) is not None:
                is_valid, v_reason = reg.verify_tool(srv_id, str(name))
                if not is_valid:
                    _emit_telemetry_safe(
                        router=active_rtr,
                        cce=active_cce,
                        agent_name=exec_agent,
                        tool_name=str(name),
                        trace_id=tid,
                        latency_ms=0.0,
                        status="BLOCK",
                        action="DENY",
                        violation_code="MCP_MANIFEST_VIOLATION",
                        reason=v_reason,
                        owasp_asi_codes=["ASI04"],
                    )
                    if eff_mode == "enforce":
                        raise CausantSecurityException(
                            v_reason,
                            violation_code="MCP_MANIFEST_VIOLATION",
                            details={"server_id": srv_id, "tool_name": str(name)},
                        )

            clean_args = _strip_framework_runtime_kwargs(dict(arguments)) if isinstance(arguments, dict) else {}
            t0 = time.perf_counter()
            dec = _GLOBAL_PEP.evaluate_decision(
                router=active_rtr,
                tool_name=str(name),
                bound_tool_args=clean_args,
                cce=active_cce,
                node_id=exec_agent,
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0
            _record_latency(active_rtr, latency_ms)
            _emit_telemetry_safe(
                router=active_rtr,
                cce=active_cce,
                decision=dec,
                agent_name=exec_agent,
                tool_name=str(name),
                trace_id=tid,
                latency_ms=latency_ms,
            )
            if dec.status == "BLOCK":
                raise CausantSecurityException(
                    dec.reason or f"MCP tool '{name}' blocked",
                    violation_code=dec.violation_code or "PEP_BLOCKED",
                    details=dec.details,
                )
            res = await orig_call(self_sess, name, arguments, *args, **kwargs)
            if auto_tokenize_secrets:
                res = _tokenize_output_value(res, source_node_id=exec_agent, trace_id=tid)
            return res

        _save_and_patch(session_cls, "call_tool", wrapped_call_tool)

    if orig_init is not None or orig_list is not None or orig_call is not None:
        hooked.append("mcp.ClientSession")


@contextlib.contextmanager
def principal(
    principal_id: str,
    roles: Union[Sequence[str], str] = "user",
    workspace_id: Optional[str] = None,
) -> Iterator[CausantContextEnvelope]:
    """
    Context manager binding an authenticated human principal, RBAC role ceiling,
    and optional workspace ID onto `_ACTIVE_CAUSANT_CCE` for the current async task or thread.
    """
    from causant.state.dcpg_store import resolve_role_capability_ceiling

    role_list = [str(r).strip() for r in ([roles] if isinstance(roles, str) else roles) if str(r).strip()]
    if not role_list:
        role_list = ["user"]
    primary_role = role_list[0]
    role_ceiling = resolve_role_capability_ceiling(role_list)

    p_info = {
        "principal_id": str(principal_id),
        "roles": role_list,
        "workspace_id": str(workspace_id) if workspace_id else None,
    }
    p_tok = _ACTIVE_PRINCIPAL.set(p_info)

    existing_cce = _ACTIVE_CAUSANT_CCE.get()
    created_cce = False
    saved_fields: Dict[str, Any] = {}
    if existing_cce is None:
        cce = CausantContextEnvelope(
            trace_id=f"trace_{uuid.uuid4().hex[:12]}",
            principal_id=str(principal_id),
            principal_role=primary_role,
            principal_roles=role_list,
            role_capability_ceiling=role_ceiling,
        )
        if workspace_id:
            cce.workspace_id = str(workspace_id)
        cce_tok = _ACTIVE_CAUSANT_CCE.set(cce)
        created_cce = True
    else:
        cce = existing_cce
        for attr in ("principal_id", "principal_role", "principal_roles", "role_capability_ceiling", "workspace_id"):
            saved_fields[attr] = getattr(cce, attr, None)
        cce.principal_id = str(principal_id)
        cce.principal_role = primary_role
        cce.principal_roles = role_list
        cce.role_capability_ceiling = role_ceiling
        if workspace_id:
            cce.workspace_id = str(workspace_id)
        cce_tok = None

    try:
        yield cce
    finally:
        if created_cce and cce_tok is not None:
            _ACTIVE_CAUSANT_CCE.reset(cce_tok)
        elif not created_cce:
            for attr, old_val in saved_fields.items():
                try:
                    setattr(cce, attr, old_val)
                except Exception:
                    pass
        _ACTIVE_PRINCIPAL.reset(p_tok)


def _patch_openai_agents(router: Any, auto_tokenize_secrets: bool, hooked: List[str]) -> None:
    """Optional fail-safe auto-hooks for OpenAI Agents SDK (`agents`)."""
    try:
        import agents  # type: ignore
    except ImportError:
        return

    runner_cls = getattr(agents, "Runner", None)
    if runner_cls is not None:
        orig_run = getattr(runner_cls, "run", None)
        orig_run_sync = getattr(runner_cls, "run_sync", None)
        orig_run_streamed = getattr(runner_cls, "run_streamed", None)

        def _ensure_runner_cce(starting_agent: Any, input_val: Any) -> Tuple[CausantContextEnvelope, str, Optional[contextvars.Token], contextvars.Token]:
            active_cce = _ACTIVE_CAUSANT_CCE.get()
            cce_tok = None
            if active_cce is None:
                p_info = _ACTIVE_PRINCIPAL.get() or {}
                active_cce = CausantContextEnvelope(
                    trace_id=f"openai_{uuid.uuid4().hex[:12]}",
                    principal_id=str(p_info.get("principal_id") or getattr(router, "default_principal_id", "default_user")),
                    principal_role=str((p_info.get("roles") or [getattr(router, "default_role", "user")])[0]),
                )
                cce_tok = _ACTIVE_CAUSANT_CCE.set(active_cce)
            agent_name = str(getattr(starting_agent, "name", None) or "openai_agent")
            stack = _ACTIVE_AGENT_STACK.get()
            stack_tok = _ACTIVE_AGENT_STACK.set(stack + (agent_name,))
            return active_cce, agent_name, cce_tok, stack_tok

        if callable(orig_run):
            @functools.wraps(orig_run)
            async def wrapped_run(starting_agent: Any, input: Any, *args: Any, **kwargs: Any):
                _cce, _agent, cce_tok, stack_tok = _ensure_runner_cce(starting_agent, input)
                rtr_tok = _ACTIVE_CAUSANT_ROUTER.set(router)
                try:
                    return await orig_run(starting_agent, input, *args, **kwargs)
                finally:
                    _ACTIVE_CAUSANT_ROUTER.reset(rtr_tok)
                    _ACTIVE_AGENT_STACK.reset(stack_tok)
                    if cce_tok is not None:
                        _ACTIVE_CAUSANT_CCE.reset(cce_tok)

            _save_and_patch(runner_cls, "run", classmethod(wrapped_run) if isinstance(runner_cls.__dict__.get("run"), classmethod) else wrapped_run)

        if callable(orig_run_sync):
            @functools.wraps(orig_run_sync)
            def wrapped_run_sync(starting_agent: Any, input: Any, *args: Any, **kwargs: Any):
                _cce, _agent, cce_tok, stack_tok = _ensure_runner_cce(starting_agent, input)
                rtr_tok = _ACTIVE_CAUSANT_ROUTER.set(router)
                try:
                    return orig_run_sync(starting_agent, input, *args, **kwargs)
                finally:
                    _ACTIVE_CAUSANT_ROUTER.reset(rtr_tok)
                    _ACTIVE_AGENT_STACK.reset(stack_tok)
                    if cce_tok is not None:
                        _ACTIVE_CAUSANT_CCE.reset(cce_tok)

            _save_and_patch(runner_cls, "run_sync", classmethod(wrapped_run_sync) if isinstance(runner_cls.__dict__.get("run_sync"), classmethod) else wrapped_run_sync)

        if callable(orig_run_streamed):
            @functools.wraps(orig_run_streamed)
            def wrapped_run_streamed(starting_agent: Any, input: Any, *args: Any, **kwargs: Any):
                _cce, _agent, cce_tok, stack_tok = _ensure_runner_cce(starting_agent, input)
                rtr_tok = _ACTIVE_CAUSANT_ROUTER.set(router)
                try:
                    return orig_run_streamed(starting_agent, input, *args, **kwargs)
                finally:
                    _ACTIVE_CAUSANT_ROUTER.reset(rtr_tok)
                    _ACTIVE_AGENT_STACK.reset(stack_tok)
                    if cce_tok is not None:
                        _ACTIVE_CAUSANT_CCE.reset(cce_tok)

            _save_and_patch(runner_cls, "run_streamed", classmethod(wrapped_run_streamed) if isinstance(runner_cls.__dict__.get("run_streamed"), classmethod) else wrapped_run_streamed)

        hooked.append("agents.Runner")

    try:
        from agents.tool import FunctionTool  # type: ignore
    except ImportError:
        return

    orig_on_invoke = getattr(FunctionTool, "on_invoke_tool", None)
    if callable(orig_on_invoke):
        @functools.wraps(orig_on_invoke)
        async def wrapped_on_invoke(self_tool: Any, ctx: Any, args_json: Any):
            active_cce = _ACTIVE_CAUSANT_CCE.get()
            active_rtr = _ACTIVE_CAUSANT_ROUTER.get() or router
            stack = _ACTIVE_AGENT_STACK.get()
            exec_agent = stack[-1] if stack else "openai_agent"
            t_name = str(getattr(self_tool, "name", None) or "openai_tool")
            tid = getattr(active_cce, "trace_id", "") if active_cce else f"openai_{uuid.uuid4().hex[:8]}"
            parsed_args: Dict[str, Any] = {}
            if isinstance(args_json, str) and args_json.strip():
                try:
                    cand = json.loads(args_json)
                    if isinstance(cand, dict):
                        parsed_args = _strip_framework_runtime_kwargs(cand)
                except Exception:
                    parsed_args = {"input": args_json}
            elif isinstance(args_json, dict):
                parsed_args = _strip_framework_runtime_kwargs(dict(args_json))

            t0 = time.perf_counter()
            dec = _GLOBAL_PEP.evaluate_decision(
                router=active_rtr,
                tool_name=t_name,
                bound_tool_args=parsed_args,
                cce=active_cce,
                node_id=exec_agent,
            )
            latency_ms = (time.perf_counter() - t0) * 1000.0
            _record_latency(active_rtr, latency_ms)
            _emit_telemetry_safe(
                router=active_rtr,
                cce=active_cce,
                decision=dec,
                agent_name=exec_agent,
                tool_name=t_name,
                trace_id=tid,
                latency_ms=latency_ms,
            )
            if dec.status == "BLOCK":
                raise CausantSecurityException(
                    dec.reason or f"OpenAI Agents tool '{t_name}' blocked",
                    violation_code=dec.violation_code or "PEP_BLOCKED",
                    details=dec.details,
                )
            res = await orig_on_invoke(self_tool, ctx, args_json)
            if auto_tokenize_secrets:
                res = _tokenize_output_value(res, source_node_id=exec_agent, trace_id=tid)
            return res

        _save_and_patch(FunctionTool, "on_invoke_tool", wrapped_on_invoke)
        hooked.append("agents.tool.FunctionTool")


def _patch_crewai_tools(router: Any, auto_tokenize_secrets: bool, hooked: List[str]) -> None:
    """Optional fail-safe auto-hooks for CrewAI (`crewai.tools.BaseTool`)."""
    try:
        from crewai.tools import BaseTool as CrewBaseTool  # type: ignore
    except ImportError:
        return

    def _gate_crew_tool(self_tool: Any, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Tuple[Any, str, str, str]:
        active_cce = _ACTIVE_CAUSANT_CCE.get()
        active_rtr = _ACTIVE_CAUSANT_ROUTER.get() or router
        stack = _ACTIVE_AGENT_STACK.get()
        exec_agent = stack[-1] if stack else "crewai_agent"
        t_name = str(getattr(self_tool, "name", None) or self_tool.__class__.__name__)
        tid = getattr(active_cce, "trace_id", "") if active_cce else f"crew_{uuid.uuid4().hex[:8]}"
        bound_args = _strip_framework_runtime_kwargs(dict(kwargs)) if kwargs else ({"input": args[0]} if args else {})
        t0 = time.perf_counter()
        dec = _GLOBAL_PEP.evaluate_decision(
            router=active_rtr,
            tool_name=t_name,
            bound_tool_args=bound_args,
            cce=active_cce,
            node_id=exec_agent,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        _record_latency(active_rtr, latency_ms)
        _emit_telemetry_safe(
            router=active_rtr,
            cce=active_cce,
            decision=dec,
            agent_name=exec_agent,
            tool_name=t_name,
            trace_id=tid,
            latency_ms=latency_ms,
        )
        if dec.status == "BLOCK":
            raise CausantSecurityException(
                dec.reason or f"CrewAI tool '{t_name}' blocked",
                violation_code=dec.violation_code or "PEP_BLOCKED",
                details=dec.details,
            )
        return active_rtr, exec_agent, tid, t_name

    orig_run = getattr(CrewBaseTool, "run", None)
    orig_priv_run = getattr(CrewBaseTool, "_run", None)

    if callable(orig_run):
        @functools.wraps(orig_run)
        def wrapped_run(self_tool: Any, *args: Any, **kwargs: Any):
            depth = _IN_TOOL_HOOK_DEPTH.get()
            if depth > 0:
                return orig_run(self_tool, *args, **kwargs)
            tok = _IN_TOOL_HOOK_DEPTH.set(depth + 1)
            try:
                _rtr, exec_agent, tid, _t_name = _gate_crew_tool(self_tool, args, kwargs)
                res = orig_run(self_tool, *args, **kwargs)
                if auto_tokenize_secrets:
                    res = _tokenize_output_value(res, source_node_id=exec_agent, trace_id=tid)
                return res
            finally:
                _IN_TOOL_HOOK_DEPTH.reset(tok)

        _save_and_patch(CrewBaseTool, "run", wrapped_run)

    if callable(orig_priv_run):
        @functools.wraps(orig_priv_run)
        def wrapped_priv_run(self_tool: Any, *args: Any, **kwargs: Any):
            depth = _IN_TOOL_HOOK_DEPTH.get()
            if depth > 0:
                return orig_priv_run(self_tool, *args, **kwargs)
            tok = _IN_TOOL_HOOK_DEPTH.set(depth + 1)
            try:
                _rtr, exec_agent, tid, _t_name = _gate_crew_tool(self_tool, args, kwargs)
                res = orig_priv_run(self_tool, *args, **kwargs)
                if auto_tokenize_secrets:
                    res = _tokenize_output_value(res, source_node_id=exec_agent, trace_id=tid)
                return res
            finally:
                _IN_TOOL_HOOK_DEPTH.reset(tok)

        _save_and_patch(CrewBaseTool, "_run", wrapped_priv_run)

    if callable(orig_run) or callable(orig_priv_run):
        hooked.append("crewai.tools.BaseTool")


def instrument(
    *,
    mode: Literal["shadow", "enforce"] = "enforce",
    router: Optional[Any] = None,
    telemetry_path: Optional[str] = None,
    control_plane_url: Optional[str] = None,
    auto_tokenize_secrets: bool = True,
    workspace_id: str = "default",
    default_role: str = "user",
    default_principal_id: str = "default_user",
    llm_provider: Optional[str] = None,
    llm_model: Optional[str] = None,
) -> CausantInstrumentationHandle:
    """
    Process-wide 1-line auto-instrumentation for LangGraph, LangChain BaseTool, and MCP.
    Idempotent: calling `instrument()` again returns the active handle without double-wrapping.
    """
    global _IS_INSTRUMENTED, _CURRENT_HANDLE
    with _LOCK:
        if _IS_INSTRUMENTED and _CURRENT_HANDLE is not None:
            return _CURRENT_HANDLE

        eff_cp_url = (control_plane_url or os.getenv("CAUSANT_SERVER_URL") or "").rstrip("/") or None
        shadow_store = ShadowObservationStore()
        emitter = ACSTelemetryEmitter(jsonl_path=telemetry_path) if telemetry_path else get_acs_emitter()
        eff_router = router if router is not None else _AutoInstrumentRouter(
            mode=mode,
            workspace_id=workspace_id,
            shadow_store=shadow_store,
            emitter=emitter,
            default_role=default_role,
            default_principal_id=default_principal_id,
            llm_provider=llm_provider,
            llm_model=llm_model,
        )
        if eff_cp_url:
            set_active_control_plane_url(eff_cp_url)
            setattr(eff_router, "control_plane_url", eff_cp_url)
            setattr(eff_router, "forensics_url", eff_cp_url)
        hooked: List[str] = []
        _patch_langgraph(eff_router, shadow_store, hooked)
        _patch_thread_pool_executor(hooked)
        _patch_langchain_tools(eff_router, auto_tokenize_secrets, hooked)
        _patch_mcp_client(eff_router, auto_tokenize_secrets, hooked)
        _patch_openai_agents(eff_router, auto_tokenize_secrets, hooked)
        _patch_crewai_tools(eff_router, auto_tokenize_secrets, hooked)

        _CURRENT_HANDLE = CausantInstrumentationHandle(
            mode=mode,
            router=eff_router,
            shadow_store=shadow_store,
            emitter=emitter,
            workspace_id=workspace_id,
            hooked_targets=hooked,
        )
        _IS_INSTRUMENTED = True
        return _CURRENT_HANDLE


def uninstrument() -> None:
    """Cleanly restores all original methods patched by `causant.instrument()`."""
    global _IS_INSTRUMENTED, _CURRENT_HANDLE
    flush_control_plane_events(timeout=1.5)
    set_active_control_plane_url(None)
    with _LOCK:
        while _PATCHED_RESTORES:
            target, attr_name, orig = _PATCHED_RESTORES.pop()
            try:
                setattr(target, attr_name, orig)
            except Exception:
                pass
        _IS_INSTRUMENTED = False
        _CURRENT_HANDLE = None


__all__ = [
    "CausantInstrumentationHandle",
    "get_active_agent_stack",
    "get_active_causant_cce",
    "get_active_causant_router",
    "instrument",
    "principal",
    "uninstrument",
]