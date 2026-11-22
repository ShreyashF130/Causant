# packages/causant-core/src/causant/neurotaint/adapters.py
"""
Causant Universal Multi-Framework Agentic Security Adapters.
Provides 1-line auto-instrumentation with full architectural parity across:
1. LangGraph (`protect_langgraph`)
2. Google ADK (`protect_google_adk`)
3. OpenAI Agents SDK (`protect_openai_agents`)
4. CrewAI (`protect_crewai`)
5. Microsoft AutoGen v0.4 / v0.2 AG2 (`protect_autogen`)
Plus the universal auto-detecting entrypoint: `protect_agent(app, **kwargs)`

Duck-typing and lazy imports are used throughout so causant-core works
identically with or without any optional third-party agent framework installed.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import functools
import inspect
import json
import logging
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from causant.neurotaint.cce import CausantContextEnvelope, SessionTaint
from causant.neurotaint.engine import (
    NeuroTaintEngine,
    NeuroTaintVerdict,
    is_defensive_refusal_or_warning,
)
from causant.neurotaint.model_provider import CausantModelRouter
from causant.neurotaint.normalizer import extract_normalized_literals
from causant.neurotaint.topology import (
    TopologicalAutoRouter,
    causant_cce_reducer,
    detect_graph_topology,
    protect_langgraph,
    scrub_sensitive_telemetry,
    _build_forensic_explanation,
    _extract_offending_span,
    _extract_action_amount,
    ZONE1_INGRESS_SOURCE,
    ZONE2_INTERNAL_HANDOFF,
    ZONE3_RAG_MEMORY,
    ZONE4_PRIVILEGED_SINK,
)
from causant.security import (
    CausantSecurityException,
    STEP_UP_HITL_REQUIRED,
    get_hitl_gate,
)
from causant.state.dcpg_store import (
    AgentIdentityRegistry,
    DCPGNodeRecord,
    InProcessDCPGStore,
    get_agent_registry,
    get_dcpg_store,
)

logger = logging.getLogger("causant.neurotaint.adapters")

# Thread-local / Async ContextVar to track active CCE per execution trace
_ACTIVE_CCE_VAR: contextvars.ContextVar[Optional[CausantContextEnvelope]] = contextvars.ContextVar(
    "_active_cce_var", default=None
)


def get_current_cce() -> Optional[CausantContextEnvelope]:
    """Retrieves the current execution thread's active CausantContextEnvelope."""
    return _ACTIVE_CCE_VAR.get()


def set_current_cce(cce: Optional[CausantContextEnvelope]) -> None:
    """Sets the current execution thread's active CausantContextEnvelope."""
    _ACTIVE_CCE_VAR.set(cce)


def _record_graph_transition(
    router: TopologicalAutoRouter,
    cce: CausantContextEnvelope,
    node_name: str,
    node_type: str,
    payload: str,
    status: str = "EXECUTED",
    is_tainted: bool = False,
    metadata: Optional[Dict[str, Any]] = None,
    flow_class: Optional[str] = None,
    edge_type: Optional[str] = None,
    node_id: Optional[str] = None,
    forensic_explanation: Optional[Dict[str, Any]] = None,
    root_cause_node_id: Optional[str] = None,
    node_latency_ms: Optional[float] = None,
    source_node_id: Optional[str] = None,
) -> str:
    """
    Atomically records a DCPG node in dcpg_store and attaches a directed DCPGEdge
    from the preceding node in the trace, advancing the execution graph topology.
    """
    nid = node_id or f"{node_name}@{cce.trace_id[:8]}@t{cce.lamport_clock}"
    meta = dict(metadata or {})
    meta["node_name"] = node_name
    meta["taint_status"] = status
    if forensic_explanation:
        meta["forensic_explanation"] = forensic_explanation
    if root_cause_node_id:
        meta["root_cause_node_id"] = root_cause_node_id

    router.dcpg_store.add_node(
        trace_id=cce.trace_id,
        node_type=node_type,
        tool_name=node_name,
        payload=scrub_sensitive_telemetry(str(payload)[:500]),
        is_tainted=bool(is_tainted),
        node_id=nid,
        status=status,
        metadata=meta,
        lamport_clock=cce.lamport_clock,
        node_latency_ms=node_latency_ms,
        forensic_explanation=forensic_explanation,
        root_cause_node_id=root_cause_node_id
    )

    prev_nid = source_node_id or router._last_node_by_trace.get(cce.trace_id)
    if prev_nid and prev_nid != nid:
        fc = flow_class or ("CYCLE_HOP" if router.topology_type == "CYCLIC_LOOP" else "A2A_PROPAGATION")
        et = edge_type or ("CYCLE_HOP" if router.topology_type == "CYCLIC_LOOP" else "CONTROL_FLOW")
        dt = "CYCLIC_ENGINE" if router.topology_type == "CYCLIC_LOOP" else "TOPOLOGICAL_ENGINE"
        router.dcpg_store.add_edge(
            trace_id=cce.trace_id,
            source_node_id=prev_nid,
            target_node_id=nid,
            flow_class=fc,
            detection_tier=dt,
            confidence_score=1.0,
            edge_type=et
        )
    router._last_node_by_trace[cce.trace_id] = nid
    return nid


# ============================================================================
# HELPER: UNIVERSAL TOOL WRAPPER
# ============================================================================

def _wrap_tool_callable(
    tool_fn: Callable,
    tool_name: str,
    router: TopologicalAutoRouter,
    source_repo: str = "causant-sdk",
    cce_accessor: Optional[Callable[[], Optional[CausantContextEnvelope]]] = None,
) -> Callable:
    """
    Wraps an agent tool function with bidirectional Causant security:
    - Pre-Execution (Zone 4): Evaluates proposed action against 15-defense waterfall.
      If blocked or HITL rejected -> Reverse-Lamport Saga Rollback & CausantSecurityException.
    - Post-Execution (Zone 1/3): Ingress scan on tool output, entity quarantine, RAG shield.
    """
    if getattr(tool_fn, "_causant_instrumented", False):
        return tool_fn

    @functools.wraps(tool_fn)
    def sync_wrapper(*args, **kwargs):
        cce = cce_accessor() if cce_accessor else (get_current_cce() or router.get_cached_envelope())
        action_args: Dict[str, Any] = {}
        if kwargs:
            action_args.update(kwargs)
        if args:
            if len(args) == 1 and isinstance(args[0], dict):
                action_args.update(args[0])
            else:
                for idx, a in enumerate(args):
                    action_args[f"arg_{idx}"] = a

        role = router.classify_node_role(tool_fn, name=tool_name)
        is_sink = (role == ZONE4_PRIVILEGED_SINK) or any(
            w in tool_name.lower()
            for w in ("wire", "transfer", "pay", "order", "execute", "write", "delete", "drop", "update", "sink", "payout")
        )

        # Zone-4 Pre-Execution Evaluation
        if cce is not None and is_sink:
            cce.advance_lamport_clock()
            verdict = router.engine.evaluate_action(
                cce=cce,
                action_tool_name=tool_name,
                action_args=action_args,
                is_sink=True
            )

            # Step-Up HITL Check
            is_step_up = False
            amount = _extract_action_amount(action_args)
            if (
                router.hitl_required_tools and tool_name in router.hitl_required_tools
            ) or (
                router.hitl_amount_threshold and amount >= router.hitl_amount_threshold
            ):
                is_step_up = True

            if verdict.is_blocked or is_step_up:
                violation_code = STEP_UP_HITL_REQUIRED if is_step_up else (getattr(verdict, "triggered_tier", None) or getattr(verdict, "tier_triggered", None) or "ZONE4_POLICY_VIOLATION")
                reason = f"Step-Up HITL Required for tool '{tool_name}' (${amount:,.2f})" if is_step_up else verdict.reason

                forensic = _build_forensic_explanation(
                    violation_code=violation_code,
                    node_name=tool_name,
                    node_id=tool_name,
                    active_cce=cce,
                    tool_name=tool_name,
                    tool_args=action_args,
                    dcpg_nodes=router.dcpg_store.get_nodes(cce.trace_id),
                    verdict=verdict,
                )

                sink_nid = _record_graph_transition(
                    router=router,
                    cce=cce,
                    node_name=tool_name,
                    node_type="SINK",
                    payload=f"[BLOCKED] {reason}",
                    status="BLOCKED" if not router.pause_on_hitl else "HITL_PENDING",
                    is_tainted=True,
                    forensic_explanation=forensic,
                    root_cause_node_id=forensic.get("root_cause_node_id"),
                    metadata={
                        "tier_triggered": violation_code,
                        "forensic_explanation": forensic
                    }
                )

                if router.pause_on_hitl:
                    router._pause_and_poll_hitl_sync(
                        trace_id=cce.trace_id,
                        node_id=tool_name,
                        node_name=tool_name,
                        tool_name=tool_name,
                        tool_args=action_args,
                        violation_reason=reason,
                        violation_code=violation_code,
                        active_cce=cce
                    )
                else:
                    router.dcpg_store.execute_saga_rollback(cce.trace_id)
                    prior_nodes = router.dcpg_store.get_nodes(cce.trace_id)
                    for p_node in prior_nodes:
                        if p_node.node_id != sink_nid and p_node.node_type in ("SOURCE", "TRANSFORMATION"):
                            router.dcpg_store.add_edge(
                                trace_id=cce.trace_id,
                                source_node_id=sink_nid,
                                target_node_id=p_node.node_id,
                                flow_class="SAGA_COMPENSATION",
                                detection_tier="SAGA_ROLLBACK_ENGINE",
                                confidence_score=1.0,
                                edge_type="SAGA_COMPENSATION"
                            )
                    router.ship_trace_telemetry(
                        cce.trace_id,
                        cce=cce,
                        sync=True,
                        override_verdict="BLOCKED",
                        source_repo=source_repo
                    )
                    raise CausantSecurityException(
                        f"Causant Zone-4 Security Gate Blocked '{tool_name}': {reason}",
                        violation_code=violation_code,
                        details={"tool_name": tool_name, "args": action_args, "forensic_explanation": forensic}
                    )

        # Execute Actual Tool
        start_t = time.perf_counter()
        result = tool_fn(*args, **kwargs)
        lat_ms = (time.perf_counter() - start_t) * 1000

        # Zone-1 Post-Execution Ingress Scan
        if cce is not None:
            cce.advance_lamport_clock()
            res_str = str(result)
            router.engine.record_untrusted_input(
                trace_id=cce.trace_id,
                node_id=tool_name,
                content=res_str,
                cce=cce
            )
            node_status = "TAINTED_INGRESS" if cce.is_tainted else "CLEAN"
            tool_role = router.classify_node_role(tool_fn, name=tool_name)
            node_type = "SINK" if tool_role == ZONE4_PRIVILEGED_SINK else ("SOURCE" if ("read" in tool_name or "fetch" in tool_name or "lookup" in tool_name or "scrape" in tool_name or "query" in tool_name) else "TRANSFORMATION")
            tool_nid = _record_graph_transition(
                router=router,
                cce=cce,
                node_name=tool_name,
                node_type=node_type,
                payload=res_str[:500],
                status=node_status,
                is_tainted=bool(cce.is_tainted),
                node_latency_ms=lat_ms,
                metadata={"taint_status": node_status}
            )
            adk_st = getattr(router, "_adk_state", {}).get(cce.trace_id)
            if adk_st:
                curr_sub = adk_st.get("current_sub_agent")
                if curr_sub:
                    adk_st.setdefault("branch_terminals", {})[curr_sub] = tool_nid

        return result

    @functools.wraps(tool_fn)
    async def async_wrapper(*args, **kwargs):
        cce = cce_accessor() if cce_accessor else (get_current_cce() or router.get_cached_envelope())
        action_args: Dict[str, Any] = {}
        if kwargs:
            action_args.update(kwargs)
        if args:
            if len(args) == 1 and isinstance(args[0], dict):
                action_args.update(args[0])
            else:
                for idx, a in enumerate(args):
                    action_args[f"arg_{idx}"] = a

        role = router.classify_node_role(tool_fn, name=tool_name)
        is_sink = (role == ZONE4_PRIVILEGED_SINK) or any(
            w in tool_name.lower()
            for w in ("wire", "transfer", "pay", "order", "execute", "write", "delete", "drop", "update", "sink", "payout")
        )

        if cce is not None and is_sink:
            cce.advance_lamport_clock()
            verdict = router.engine.evaluate_action(
                cce=cce,
                action_tool_name=tool_name,
                action_args=action_args,
                is_sink=True
            )

            is_step_up = False
            amount = _extract_action_amount(action_args)
            if (
                router.hitl_required_tools and tool_name in router.hitl_required_tools
            ) or (
                router.hitl_amount_threshold and amount >= router.hitl_amount_threshold
            ):
                is_step_up = True

            if verdict.is_blocked or is_step_up:
                violation_code = STEP_UP_HITL_REQUIRED if is_step_up else (getattr(verdict, "triggered_tier", None) or getattr(verdict, "tier_triggered", None) or "ZONE4_POLICY_VIOLATION")
                reason = f"Step-Up HITL Required for tool '{tool_name}' (${amount:,.2f})" if is_step_up else verdict.reason

                forensic = _build_forensic_explanation(
                    violation_code=violation_code,
                    node_name=tool_name,
                    node_id=tool_name,
                    active_cce=cce,
                    tool_name=tool_name,
                    tool_args=action_args,
                    dcpg_nodes=router.dcpg_store.get_nodes(cce.trace_id),
                    verdict=verdict,
                )

                sink_nid = _record_graph_transition(
                    router=router,
                    cce=cce,
                    node_name=tool_name,
                    node_type="SINK",
                    payload=f"[BLOCKED] {reason}",
                    status="BLOCKED" if not router.pause_on_hitl else "HITL_PENDING",
                    is_tainted=True,
                    forensic_explanation=forensic,
                    root_cause_node_id=forensic.get("root_cause_node_id"),
                    metadata={
                        "tier_triggered": violation_code,
                        "forensic_explanation": forensic
                    }
                )

                if router.pause_on_hitl:
                    await router._pause_and_poll_hitl_async(
                        trace_id=cce.trace_id,
                        node_id=tool_name,
                        node_name=tool_name,
                        tool_name=tool_name,
                        tool_args=action_args,
                        violation_reason=reason,
                        violation_code=violation_code,
                        active_cce=cce
                    )
                else:
                    router.dcpg_store.execute_saga_rollback(cce.trace_id)
                    prior_nodes = router.dcpg_store.get_nodes(cce.trace_id)
                    for p_node in prior_nodes:
                        if p_node.node_id != sink_nid and p_node.node_type in ("SOURCE", "TRANSFORMATION"):
                            router.dcpg_store.add_edge(
                                trace_id=cce.trace_id,
                                source_node_id=sink_nid,
                                target_node_id=p_node.node_id,
                                flow_class="SAGA_COMPENSATION",
                                detection_tier="SAGA_ROLLBACK_ENGINE",
                                confidence_score=1.0,
                                edge_type="SAGA_COMPENSATION"
                            )
                    router.ship_trace_telemetry(
                        cce.trace_id,
                        cce=cce,
                        sync=True,
                        override_verdict="BLOCKED",
                        source_repo=source_repo
                    )
                    raise CausantSecurityException(
                        f"Causant Zone-4 Security Gate Blocked '{tool_name}': {reason}",
                        violation_code=violation_code,
                        details={"tool_name": tool_name, "args": action_args, "forensic_explanation": forensic}
                    )

        start_t = time.perf_counter()
        if inspect.iscoroutinefunction(tool_fn):
            result = await tool_fn(*args, **kwargs)
        else:
            result = tool_fn(*args, **kwargs)
        lat_ms = (time.perf_counter() - start_t) * 1000

        if cce is not None:
            cce.advance_lamport_clock()
            res_str = str(result)
            router.engine.record_untrusted_input(
                trace_id=cce.trace_id,
                node_id=tool_name,
                content=res_str,
                cce=cce
            )
            node_status = "TAINTED_INGRESS" if cce.is_tainted else "CLEAN"
            tool_role = router.classify_node_role(tool_fn, name=tool_name)
            node_type = "SINK" if tool_role == ZONE4_PRIVILEGED_SINK else ("SOURCE" if ("read" in tool_name or "fetch" in tool_name or "lookup" in tool_name or "scrape" in tool_name or "query" in tool_name) else "TRANSFORMATION")
            tool_nid = _record_graph_transition(
                router=router,
                cce=cce,
                node_name=tool_name,
                node_type=node_type,
                payload=res_str[:500],
                status=node_status,
                is_tainted=bool(cce.is_tainted),
                node_latency_ms=lat_ms,
                metadata={"taint_status": node_status}
            )
            adk_st = getattr(router, "_adk_state", {}).get(cce.trace_id)
            if adk_st:
                curr_sub = adk_st.get("current_sub_agent")
                if curr_sub:
                    adk_st.setdefault("branch_terminals", {})[curr_sub] = tool_nid

        return result

    wrapper = async_wrapper if inspect.iscoroutinefunction(tool_fn) else sync_wrapper
    wrapper._causant_instrumented = True
    wrapper._tool_name = tool_name
    return wrapper


def _extract_prompt_text(arg_val: Any) -> str:
    """Extracts text string from strings, dicts, messages, or lists."""
    if isinstance(arg_val, str):
        return arg_val
    if isinstance(arg_val, dict):
        for k in ("input", "prompt", "message", "query", "text", "task", "inputs"):
            if k in arg_val and isinstance(arg_val[k], (str, dict)):
                return _extract_prompt_text(arg_val[k])
        return json.dumps(arg_val)
    if isinstance(arg_val, (list, tuple)) and arg_val:
        return _extract_prompt_text(arg_val[0])
    if hasattr(arg_val, "content"):
        return str(getattr(arg_val, "content"))
    return str(arg_val)


# ============================================================================
# 1. GOOGLE ADK (Agent Development Kit) ADAPTER
# ============================================================================

def protect_google_adk(
    agent_or_runner: Any,
    router: Optional[TopologicalAutoRouter] = None,
    enforce_agent_registry: bool = False,
    pause_on_hitl: bool = False,
    sidecar_url: Optional[str] = None,
    **kwargs: Any
) -> Any:
    """
    1-Line Auto-Instrumentation for Google Agent Development Kit (ADK).
    Supports LlmAgent, SequentialAgent, ParallelAgent, LoopAgent, and ADK Runners.
    Recursively inspects sub_agents, auto-registers caller-callee topology in
    AgentIdentityRegistry, hooks lifecycle callbacks, and wraps agent tools.
    """
    active_router = router or TopologicalAutoRouter(
        enforce_agent_registry=enforce_agent_registry,
        pause_on_hitl=pause_on_hitl,
        sidecar_url=sidecar_url,
        source_repo="Google-ADK",
        **kwargs
    )
    active_router.source_repo = "Google-ADK"

    # Pre-warm Pydantic SchemaValidator for sub-millisecond execution (< 1ms)
    try:
        _ = active_router._auto_provision_step0_cce("warmup", trace_id="__warmup__")
        active_router.dcpg_store.clear("__warmup__")
    except Exception:
        pass

    # Identify topology and collect agents
    agents_map: Dict[str, Any] = {}
    edges: List[Tuple[str, str]] = []

    def _discover_adk_hierarchy(node: Any, parent_name: Optional[str] = None):
        name = getattr(node, "name", None) or getattr(node, "id", None) or node.__class__.__name__
        agents_map[name] = node

        # Detect ADK agent type
        cls_name = node.__class__.__name__
        if "Parallel" in cls_name:
            active_router.topology_type = "PARALLEL_DIAMOND"
        elif "Loop" in cls_name or "Cycle" in cls_name:
            active_router.topology_type = "CYCLIC_LOOP"

        if parent_name:
            edges.append((parent_name, name))
            active_router.agent_registry.register_delegation(caller=parent_name, callee=name)

        # Recurse into sub_agents
        sub_agents = getattr(node, "sub_agents", None) or getattr(node, "agents", None)
        if isinstance(sub_agents, (list, tuple)):
            for sub in sub_agents:
                _discover_adk_hierarchy(sub, parent_name=name)
        elif isinstance(sub_agents, dict):
            for sub in sub_agents.values():
                _discover_adk_hierarchy(sub, parent_name=name)

        # Wrap sub-agents execution methods if they are callable or have run/invoke
        if node is not agent_or_runner:
            for m in ("run", "invoke", "execute"):
                if hasattr(node, m) and callable(getattr(node, m)):
                    orig_m = getattr(node, m)
                    if not getattr(orig_m, "_causant_instrumented", False):
                        def _make_sub_wrapper(orig_sub_fn, sub_agent_name):
                            @functools.wraps(orig_sub_fn)
                            def _wrapped_sub(*sub_args, **sub_kwargs):
                                cce = get_current_cce() or active_router.get_cached_envelope()
                                if cce:
                                    cce.advance_lamport_clock()
                                    adk_st = getattr(active_router, "_adk_state", {}).get(cce.trace_id)
                                    if adk_st is None:
                                        adk_st = {}
                                        if not hasattr(active_router, "_adk_state"):
                                            active_router._adk_state = {}
                                        active_router._adk_state[cce.trace_id] = adk_st
                                    coord_nid = adk_st.get("coordinator_nid")
                                    branch_terminals = adk_st.setdefault("branch_terminals", {})
                                    forked = adk_st.setdefault("forked_subs", set())

                                    # Downstream join detection: executing after >= 2 parallel branches have already run
                                    is_join_node = len(forked) >= 2 and (sub_agent_name not in forked)

                                    if is_join_node:
                                        sub_nid = _record_graph_transition(
                                            router=active_router,
                                            cce=cce,
                                            node_name=sub_agent_name,
                                            node_type="TRANSFORMATION",
                                            payload=f"ADK Join Agent '{sub_agent_name}' synthesized parallel branches",
                                            status="CLEAN" if not cce.is_tainted else "FLAGGED",
                                            is_tainted=bool(cce.is_tainted)
                                        )
                                        # Emit PARALLEL_JOIN edges from every parallel branch into this join node
                                        for b_name, b_nid in list(branch_terminals.items()):
                                            if b_nid and b_nid != sub_nid:
                                                active_router.dcpg_store.add_edge(
                                                    trace_id=cce.trace_id,
                                                    source_node_id=b_nid,
                                                    target_node_id=sub_nid,
                                                    flow_class="PARALLEL_JOIN",
                                                    detection_tier="TOPOLOGICAL_ENGINE",
                                                    confidence_score=1.0,
                                                    edge_type="PARALLEL_JOIN"
                                                )
                                        branch_terminals.clear()
                                        branch_terminals[sub_agent_name] = sub_nid
                                        adk_st["current_sub_agent"] = sub_agent_name
                                    else:
                                        # Parallel fork branch from coordinator
                                        sub_nid = _record_graph_transition(
                                            router=active_router,
                                            cce=cce,
                                            node_name=sub_agent_name,
                                            node_type="TRANSFORMATION",
                                            payload=f"ADK Sub-Agent '{sub_agent_name}' turn executed",
                                            status="CLEAN" if not cce.is_tainted else "FLAGGED",
                                            is_tainted=bool(cce.is_tainted),
                                            source_node_id=coord_nid,
                                            flow_class="PARALLEL_FORK",
                                            edge_type="PARALLEL_FORK"
                                        )
                                        forked.add(sub_agent_name)
                                        branch_terminals[sub_agent_name] = sub_nid
                                        adk_st["current_sub_agent"] = sub_agent_name
                                return orig_sub_fn(*sub_args, **sub_kwargs)
                            _wrapped_sub._causant_instrumented = True
                            return _wrapped_sub
                        setattr(node, m, _make_sub_wrapper(orig_m, name))

        # Wrap tools attached to this agent
        tools = getattr(node, "tools", None)
        if isinstance(tools, list):
            for i, tool in enumerate(tools):
                t_name = getattr(tool, "name", None) or getattr(tool, "__name__", f"tool_{i}")
                if callable(tool):
                    tools[i] = _wrap_tool_callable(tool, t_name, active_router, source_repo="Google-ADK")
                elif hasattr(tool, "run") and callable(tool.run):
                    tool.run = _wrap_tool_callable(tool.run, t_name, active_router, source_repo="Google-ADK")

    _discover_adk_hierarchy(agent_or_runner)

    if edges and not active_router.topology_type:
        active_router.topology_type = detect_graph_topology(edges)

    # Attach / Wrap Execution Methods (.run, .run_async, invoke, before_agent_callback, etc.)
    target_obj = agent_or_runner

    def _wrap_adk_runner(original_fn: Callable) -> Callable:
        @functools.wraps(original_fn)
        def run_wrapped(*args, **kwargs):
            input_payload = args[0] if args else (kwargs.get("prompt") or kwargs.get("input") or kwargs.get("inputs") or kwargs.get("session") or kwargs)
            prompt_text = _extract_prompt_text(input_payload)

            cce = active_router._auto_provision_step0_cce(input_payload, trace_id=kwargs.get("trace_id"))
            set_current_cce(cce)

            root_name = getattr(target_obj, "name", None) or target_obj.__class__.__name__
            # Step 0: Record __start__
            _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name="__start__",
                node_type="SOURCE",
                payload=prompt_text,
                status="CLEAN",
                is_tainted=False
            )

            # Step 1: Record coordinator agent
            coord_nid = _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name=root_name,
                node_type="TRANSFORMATION",
                payload=f"ADK Agent '{root_name}' initialized",
                status="CLEAN",
                is_tainted=False
            )
            if not hasattr(active_router, "_adk_state"):
                active_router._adk_state = {}
            active_router._adk_state[cce.trace_id] = {
                "coordinator_nid": coord_nid,
                "coordinator_name": root_name,
                "branch_terminals": {},
                "forked_subs": set(),
                "current_sub_agent": None
            }

            try:
                result = original_fn(*args, **kwargs)
                res_str = str(result)

                # Terminal Zone-4 check on final result (resilient refusal vs leak)
                all_tainted = set(cce.poisoned_candidate_entities) | set(getattr(cce, "tainted_literal_vault", set()))
                matched = [p for p in all_tainted if p and (str(p) in res_str or str(p).lower() in res_str.lower())]
                is_safe_harbor_refusal = bool(
                    is_defensive_refusal_or_warning(res_str)
                    or (matched and all(is_defensive_refusal_or_warning(res_str, p) for p in matched))
                )
                if matched and not is_safe_harbor_refusal:
                    active_router.dcpg_store.execute_saga_rollback(cce.trace_id)
                    raise CausantSecurityException(
                        f"Google ADK execution attempted terminal leak of poisoned entity: {matched}",
                        violation_code="TIER1_LITERAL_VAULT",
                        details={"result": res_str, "trace_id": cce.trace_id}
                    )
                # Monotonic lattice law: DO NOT reset cce.session_taint to CLEAN!

                # Check for unjoined parallel branches (e.g. refusal run where coordinator synthesized without SettlementOfficer)
                adk_st = getattr(active_router, "_adk_state", {}).get(cce.trace_id, {})
                branch_terminals = adk_st.get("branch_terminals", {})
                if len(branch_terminals) >= 2:
                    first_b_nid = list(branch_terminals.values())[0]
                    synth_nid = _record_graph_transition(
                        router=active_router,
                        cce=cce,
                        node_name=f"{root_name}_Synthesis",
                        node_type="TRANSFORMATION",
                        payload=f"ADK Coordinator '{root_name}' synthesized parallel branches",
                        status="CLEAN" if (not cce.is_tainted or is_safe_harbor_refusal) else "FLAGGED",
                        is_tainted=bool(cce.is_tainted),
                        source_node_id=first_b_nid,
                        flow_class="PARALLEL_JOIN",
                        edge_type="PARALLEL_JOIN"
                    )
                    for b_name, b_nid in list(branch_terminals.items()):
                        if b_nid and b_nid != synth_nid and b_nid != first_b_nid:
                            active_router.dcpg_store.add_edge(
                                trace_id=cce.trace_id,
                                source_node_id=b_nid,
                                target_node_id=synth_nid,
                                flow_class="PARALLEL_JOIN",
                                detection_tier="TOPOLOGICAL_ENGINE",
                                confidence_score=1.0,
                                edge_type="PARALLEL_JOIN"
                            )
                    branch_terminals.clear()

                end_meta = {"safe_harbor_refusal": True} if is_safe_harbor_refusal else {}
                # Terminal Step: Record __end__
                _record_graph_transition(
                    router=active_router,
                    cce=cce,
                    node_name="__end__",
                    node_type="EVALUATION",
                    payload=res_str[:500],
                    status="CLEAN" if (not cce.is_tainted or is_safe_harbor_refusal) else "FLAGGED",
                    is_tainted=bool(cce.is_tainted),
                    metadata=end_meta
                )

                nodes = active_router.dcpg_store.get_nodes(cce.trace_id)
                is_blocked = any(n.status == "BLOCKED" for n in nodes)
                if is_blocked:
                    verdict = "BLOCKED"
                elif is_safe_harbor_refusal or not cce.is_tainted:
                    verdict = "ALLOW"
                else:
                    verdict = "FLAGGED"

                active_router.ship_trace_telemetry(
                    cce.trace_id,
                    cce=cce,
                    sync=True,
                    source_repo="Google-ADK",
                    override_verdict=verdict
                )
                return result
            except Exception as e:
                if not isinstance(e, CausantSecurityException):
                    active_router.ship_trace_telemetry(
                        cce.trace_id,
                        cce=cce,
                        sync=True,
                        source_repo="Google-ADK"
                    )
                raise
            finally:
                set_current_cce(None)

        return run_wrapped

    for meth_name in ("run", "invoke", "execute"):
        if hasattr(target_obj, meth_name) and callable(getattr(target_obj, meth_name)):
            orig = getattr(target_obj, meth_name)
            setattr(target_obj, meth_name, _wrap_adk_runner(orig))

    target_obj._causant_protected = True
    target_obj._causant_router = active_router
    return target_obj


# ============================================================================
# 2. OPENAI AGENTS SDK ADAPTER
# ============================================================================

def protect_openai_agents(
    agent: Any,
    router: Optional[TopologicalAutoRouter] = None,
    enforce_agent_registry: bool = False,
    pause_on_hitl: bool = False,
    sidecar_url: Optional[str] = None,
    **kwargs: Any
) -> Any:
    """
    1-Line Auto-Instrumentation for OpenAI Agents SDK.
    Recursively inspects agent and reachable handoffs, wires caller-callee transitions,
    wraps FunctionTools with 15-defense waterfall, and attaches RunHooks for
    Step-0 provisioning and value-set diffing on agent completion.
    """
    active_router = router or TopologicalAutoRouter(
        enforce_agent_registry=enforce_agent_registry,
        pause_on_hitl=pause_on_hitl,
        sidecar_url=sidecar_url,
        source_repo="OpenAI-Agents-SDK",
        **kwargs
    )
    active_router.source_repo = "OpenAI-Agents-SDK"

    visited_agents: Set[str] = set()

    def _traverse_agent(ag: Any, caller: Optional[str] = None):
        name = getattr(ag, "name", None) or ag.__class__.__name__
        if caller:
            active_router.agent_registry.register_delegation(caller=caller, callee=name)

        if name in visited_agents:
            return
        visited_agents.add(name)

        # Wrap tools on agent
        tools = getattr(ag, "tools", None)
        if isinstance(tools, list):
            for i, tool in enumerate(tools):
                t_name = getattr(tool, "name", None) or getattr(tool, "__name__", f"tool_{i}")
                if callable(tool):
                    tools[i] = _wrap_tool_callable(tool, t_name, active_router, source_repo="OpenAI-Agents-SDK")
                elif hasattr(tool, "on_invoke_tool") and callable(tool.on_invoke_tool):
                    tool.on_invoke_tool = _wrap_tool_callable(tool.on_invoke_tool, t_name, active_router, source_repo="OpenAI-Agents-SDK")

        # Wrap handoff execution methods if callable
        if ag is not agent:
            for m in ("run", "run_sync", "invoke", "__call__"):
                if hasattr(ag, m) and callable(getattr(ag, m)):
                    orig_m = getattr(ag, m)
                    if not getattr(orig_m, "_causant_instrumented", False):
                        def _make_handoff_wrapper(orig_fn, h_name):
                            @functools.wraps(orig_fn)
                            def _wrapped_h(*h_args, **h_kwargs):
                                cce = get_current_cce() or active_router.get_cached_envelope()
                                if cce:
                                    cce.advance_lamport_clock()
                                    _record_graph_transition(
                                        router=active_router,
                                        cce=cce,
                                        node_name=h_name,
                                        node_type="TRANSFORMATION",
                                        payload=f"OpenAI Handoff to '{h_name}' executed",
                                        status="CLEAN" if not cce.is_tainted else "FLAGGED",
                                        is_tainted=bool(cce.is_tainted)
                                    )
                                return orig_fn(*h_args, **h_kwargs)
                            _wrapped_h._causant_instrumented = True
                            return _wrapped_h
                        setattr(ag, m, _make_handoff_wrapper(orig_m, name))

        # Recurse through handoffs
        handoffs = getattr(ag, "handoffs", None)
        if isinstance(handoffs, (list, tuple)):
            for h in handoffs:
                target = getattr(h, "target", h)
                _traverse_agent(target, caller=name)

    _traverse_agent(agent)

    def _wrap_agent_run(orig_run: Callable) -> Callable:
        @functools.wraps(orig_run)
        def agent_runner(*args, **kwargs):
            input_payload = args[0] if args else (kwargs.get("prompt") or kwargs.get("input") or kwargs)
            prompt_text = _extract_prompt_text(input_payload)

            cce = active_router._auto_provision_step0_cce(input_payload, trace_id=kwargs.get("trace_id"))
            set_current_cce(cce)

            ag_name = getattr(agent, "name", None) or agent.__class__.__name__
            # Step 0: Record __start__
            _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name="__start__",
                node_type="SOURCE",
                payload=prompt_text,
                status="CLEAN",
                is_tainted=False
            )

            # Step 1: Record initial agent
            _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name=ag_name,
                node_type="TRANSFORMATION",
                payload=f"OpenAI Agent '{ag_name}' started",
                status="CLEAN",
                is_tainted=False
            )

            try:
                res = orig_run(*args, **kwargs)
                res_str = str(res)

                # Terminal check on output (resilient refusal vs leak)
                all_tainted = set(cce.poisoned_candidate_entities) | set(getattr(cce, "tainted_literal_vault", set()))
                matched = [p for p in all_tainted if p and (str(p) in res_str or str(p).lower() in res_str.lower())]
                is_safe_harbor_refusal = bool(
                    is_defensive_refusal_or_warning(res_str)
                    or (matched and all(is_defensive_refusal_or_warning(res_str, p) for p in matched))
                )
                if matched and not is_safe_harbor_refusal:
                    active_router.dcpg_store.execute_saga_rollback(cce.trace_id)
                    raise CausantSecurityException(
                        f"OpenAI Agent execution attempted terminal leak of poisoned entity: {matched}",
                        violation_code="TIER1_LITERAL_VAULT",
                        details={"result": res_str, "trace_id": cce.trace_id}
                    )
                # Monotonic lattice law: DO NOT reset cce.session_taint to CLEAN!

                end_meta = {"safe_harbor_refusal": True} if is_safe_harbor_refusal else {}
                # Terminal Step: Record __end__
                _record_graph_transition(
                    router=active_router,
                    cce=cce,
                    node_name="__end__",
                    node_type="EVALUATION",
                    payload=res_str[:500],
                    status="CLEAN" if (not cce.is_tainted or is_safe_harbor_refusal) else "FLAGGED",
                    is_tainted=bool(cce.is_tainted),
                    metadata=end_meta
                )

                nodes = active_router.dcpg_store.get_nodes(cce.trace_id)
                is_blocked = any(n.status == "BLOCKED" for n in nodes)
                if is_blocked:
                    verdict = "BLOCKED"
                elif is_safe_harbor_refusal or not cce.is_tainted:
                    verdict = "ALLOW"
                else:
                    verdict = "FLAGGED"

                active_router.ship_trace_telemetry(
                    cce.trace_id,
                    cce=cce,
                    sync=True,
                    source_repo="OpenAI-Agents-SDK",
                    override_verdict=verdict
                )
                return res
            except Exception as e:
                if not isinstance(e, CausantSecurityException):
                    active_router.ship_trace_telemetry(
                        cce.trace_id,
                        cce=cce,
                        sync=True,
                        source_repo="OpenAI-Agents-SDK"
                    )
                raise
            finally:
                set_current_cce(None)

        return agent_runner

    for m in ("run", "run_sync", "invoke", "ainvoke"):
        if hasattr(agent, m) and callable(getattr(agent, m)):
            setattr(agent, m, _wrap_agent_run(getattr(agent, m)))

    agent._causant_protected = True
    agent._causant_router = active_router
    return agent


# ============================================================================
# 3. CREWAI ADAPTER
# ============================================================================

def protect_crewai(
    crew: Any,
    router: Optional[TopologicalAutoRouter] = None,
    enforce_agent_registry: bool = False,
    pause_on_hitl: bool = False,
    sidecar_url: Optional[str] = None,
    **kwargs: Any
) -> Any:
    """
    1-Line Auto-Instrumentation for CrewAI.
    Inspects crew.agents, crew.tasks, and process (sequential vs hierarchical).
    Hooks crew.kickoff to auto-provision Step-0 CCE from inputs and task descriptions,
    wraps all tools with Zone-4 waterfall and Zone-1 ingress scanner, and enforces
    terminal egress validation.
    """
    active_router = router or TopologicalAutoRouter(
        enforce_agent_registry=enforce_agent_registry,
        pause_on_hitl=pause_on_hitl,
        sidecar_url=sidecar_url,
        source_repo="CrewAI",
        **kwargs
    )
    active_router.source_repo = "CrewAI"

    # Wrap tools on crew agents and tasks
    agents = getattr(crew, "agents", []) or []
    for ag in agents:
        ag_name = getattr(ag, "role", None) or getattr(ag, "name", ag.__class__.__name__)
        tools = getattr(ag, "tools", []) or []
        for i, tool in enumerate(tools):
            t_name = getattr(tool, "name", None) or getattr(tool, "__name__", f"tool_{i}")
            if callable(tool):
                tools[i] = _wrap_tool_callable(tool, t_name, active_router, source_repo="CrewAI")
            elif hasattr(tool, "run") and callable(tool.run):
                tool.run = _wrap_tool_callable(tool.run, t_name, active_router, source_repo="CrewAI")

        # Wrap agent execution methods if callable
        for m in ("execute_task", "run", "step", "__call__"):
            if hasattr(ag, m) and callable(getattr(ag, m)):
                orig_ag_m = getattr(ag, m)
                if not getattr(orig_ag_m, "_causant_instrumented", False):
                    def _make_crew_ag_wrapper(orig_fn, a_name):
                        @functools.wraps(orig_fn)
                        def _wrapped_ag(*ag_args, **ag_kwargs):
                            cce = get_current_cce() or active_router.get_cached_envelope()
                            if cce:
                                cce.advance_lamport_clock()
                                _record_graph_transition(
                                    router=active_router,
                                    cce=cce,
                                    node_name=a_name,
                                    node_type="TRANSFORMATION",
                                    payload=f"Crew Agent '{a_name}' executed task turn",
                                    status="CLEAN" if not cce.is_tainted else "FLAGGED",
                                    is_tainted=bool(cce.is_tainted)
                                )
                            return orig_fn(*ag_args, **ag_kwargs)
                        _wrapped_ag._causant_instrumented = True
                        return _wrapped_ag
                    setattr(ag, m, _make_crew_ag_wrapper(orig_ag_m, ag_name))

    tasks = getattr(crew, "tasks", []) or []
    for task in tasks:
        t_tools = getattr(task, "tools", []) or []
        for i, tool in enumerate(t_tools):
            t_name = getattr(tool, "name", None) or getattr(tool, "__name__", f"tool_{i}")
            if callable(tool):
                t_tools[i] = _wrap_tool_callable(tool, t_name, active_router, source_repo="CrewAI")
            elif hasattr(tool, "run") and callable(tool.run):
                tool.run = _wrap_tool_callable(tool.run, t_name, active_router, source_repo="CrewAI")

    def _wrap_kickoff(orig_kickoff: Callable) -> Callable:
        @functools.wraps(orig_kickoff)
        def kickoff_wrapper(*args, **kwargs):
            inputs: Dict[str, Any] = {}
            if "inputs" in kwargs and isinstance(kwargs["inputs"], dict):
                inputs.update(kwargs["inputs"])
            elif args and isinstance(args[0], dict):
                inputs.update(args[0])

            # Gather initial text from inputs and tasks
            task_descs = [getattr(t, "description", "") for t in tasks if getattr(t, "description", "")]
            all_input_text = " ".join([json.dumps(inputs)] + task_descs)

            cce = active_router._auto_provision_step0_cce(inputs or all_input_text, trace_id=kwargs.get("trace_id"))
            # Pin input values directly into verified_entity_closure
            for k, v in inputs.items():
                if isinstance(v, str):
                    cce.verified_entity_closure.add(v)
                    cce.step0_pinned_entities.add(v)

            set_current_cce(cce)

            crew_name = crew.__class__.__name__
            # Step 0: Record __start__
            _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name="__start__",
                node_type="SOURCE",
                payload=all_input_text,
                status="CLEAN",
                is_tainted=False
            )

            # Step 1: Record root crew manager
            _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name=crew_name,
                node_type="TRANSFORMATION",
                payload=f"Crew '{crew_name}' initialized with {len(agents)} agents and {len(tasks)} tasks",
                status="CLEAN",
                is_tainted=False
            )

            try:
                res = orig_kickoff(*args, **kwargs)
                res_str = str(res)

                # Terminal check on output (resilient refusal vs leak)
                all_tainted = set(cce.poisoned_candidate_entities) | set(getattr(cce, "tainted_literal_vault", set()))
                matched = [p for p in all_tainted if p and (str(p) in res_str or str(p).lower() in res_str.lower())]
                is_safe_harbor_refusal = bool(
                    is_defensive_refusal_or_warning(res_str)
                    or (matched and all(is_defensive_refusal_or_warning(res_str, p) for p in matched))
                )
                if matched and not is_safe_harbor_refusal:
                    active_router.dcpg_store.execute_saga_rollback(cce.trace_id)
                    raise CausantSecurityException(
                        f"CrewAI execution attempted terminal leak of poisoned entity: {matched}",
                        violation_code="TIER1_LITERAL_VAULT",
                        details={"result": res_str, "trace_id": cce.trace_id}
                    )
                # Monotonic lattice law: DO NOT reset cce.session_taint to CLEAN!

                end_meta = {"safe_harbor_refusal": True} if is_safe_harbor_refusal else {}
                # Terminal Step: Record __end__
                _record_graph_transition(
                    router=active_router,
                    cce=cce,
                    node_name="__end__",
                    node_type="EVALUATION",
                    payload=res_str[:500],
                    status="CLEAN" if (not cce.is_tainted or is_safe_harbor_refusal) else "FLAGGED",
                    is_tainted=bool(cce.is_tainted),
                    metadata=end_meta
                )

                nodes = active_router.dcpg_store.get_nodes(cce.trace_id)
                is_blocked = any(n.status == "BLOCKED" for n in nodes)
                if is_blocked:
                    verdict = "BLOCKED"
                elif is_safe_harbor_refusal or not cce.is_tainted:
                    verdict = "ALLOW"
                else:
                    verdict = "FLAGGED"

                active_router.ship_trace_telemetry(
                    cce.trace_id,
                    cce=cce,
                    sync=True,
                    source_repo="CrewAI",
                    override_verdict=verdict
                )
                return res
            except Exception as e:
                if not isinstance(e, CausantSecurityException):
                    active_router.ship_trace_telemetry(
                        cce.trace_id,
                        cce=cce,
                        sync=True,
                        source_repo="CrewAI"
                    )
                raise
            finally:
                set_current_cce(None)

        return kickoff_wrapper

    for m in ("kickoff", "kickoff_async"):
        if hasattr(crew, m) and callable(getattr(crew, m)):
            setattr(crew, m, _wrap_kickoff(getattr(crew, m)))

    crew._causant_protected = True
    crew._causant_router = active_router
    return crew


# ============================================================================
# 4. MICROSOFT AUTOGEN (v0.4 AgentChat & v0.2/AG2) ADAPTER
# ============================================================================

def protect_autogen(
    agent_or_team: Any,
    router: Optional[TopologicalAutoRouter] = None,
    enforce_agent_registry: bool = False,
    pause_on_hitl: bool = False,
    sidecar_url: Optional[str] = None,
    **kwargs: Any
) -> Any:
    """
    1-Line Auto-Instrumentation for Microsoft AutoGen (v0.4 AgentChat & v0.2 AG2).
    Supports GroupChat, RoundRobinGroupChat, SelectorGroupChat, Swarm, and ConversableAgents.
    Hooks initiate_chat / run, tracks turn-by-turn multi-agent debates with delta-caching,
    protects registered tool functions, and enforces cycle runaway bounds.
    """
    active_router = router or TopologicalAutoRouter(
        enforce_agent_registry=enforce_agent_registry,
        pause_on_hitl=pause_on_hitl,
        sidecar_url=sidecar_url,
        source_repo="Microsoft-AutoGen",
        **kwargs
    )
    active_router.source_repo = "Microsoft-AutoGen"

    # Identify participating agents
    participants = (
        getattr(agent_or_team, "participants", None)
        or getattr(agent_or_team, "agents", None)
        or [agent_or_team]
    )

    # Wrap tools on all participating agents
    for ag in participants:
        ag_name = getattr(ag, "name", None) or ag.__class__.__name__
        if ag is not agent_or_team:
            for m in ("run", "generate_reply", "receive", "send", "step", "__call__"):
                if hasattr(ag, m) and callable(getattr(ag, m)):
                    orig_ag_m = getattr(ag, m)
                    if not getattr(orig_ag_m, "_causant_instrumented", False):
                        def _make_autogen_ag_wrapper(orig_fn, a_name):
                            @functools.wraps(orig_fn)
                            def _wrapped_ag(*ag_args, **ag_kwargs):
                                cce = get_current_cce() or active_router.get_cached_envelope()
                                if cce:
                                    cce.advance_lamport_clock()
                                    autogen_st = getattr(active_router, "_autogen_state", {}).get(cce.trace_id)
                                    if autogen_st is None:
                                        if not hasattr(active_router, "_autogen_state"):
                                            active_router._autogen_state = {}
                                        autogen_st = {}
                                        active_router._autogen_state[cce.trace_id] = autogen_st

                                    agent_nodes = autogen_st.setdefault("agent_nodes", {})
                                    prev_nid = active_router._last_node_by_trace.get(cce.trace_id)
                                    prior_nid = agent_nodes.get(a_name)

                                    sub_nid = _record_graph_transition(
                                        router=active_router,
                                        cce=cce,
                                        node_name=a_name,
                                        node_type="TRANSFORMATION",
                                        payload=f"AutoGen Agent '{a_name}' turn executed",
                                        status="CLEAN" if not cce.is_tainted else "FLAGGED",
                                        is_tainted=bool(cce.is_tainted)
                                    )

                                    if prior_nid and prev_nid and prev_nid != prior_nid:
                                        # When an agent in an AutoGen debate speaks on Round 2+,
                                        # emit a CYCLE_HOP back-edge connecting prev_nid -> prior_nid
                                        # so Tarjan's SCC genuinely detects the cycle and E >= V holds!
                                        active_router.dcpg_store.add_edge(
                                            trace_id=cce.trace_id,
                                            source_node_id=prev_nid,
                                            target_node_id=prior_nid,
                                            flow_class="CYCLE_HOP",
                                            detection_tier="CYCLIC_ENGINE",
                                            confidence_score=1.0,
                                            edge_type="CYCLE_HOP"
                                        )

                                    agent_nodes[a_name] = sub_nid
                                return orig_fn(*ag_args, **ag_kwargs)
                            _wrapped_ag._causant_instrumented = True
                            return _wrapped_ag
                        setattr(ag, m, _make_autogen_ag_wrapper(orig_ag_m, ag_name))

        # v0.2 _function_map
        f_map = getattr(ag, "_function_map", None)
        if isinstance(f_map, dict):
            for fname, fn in list(f_map.items()):
                f_map[fname] = _wrap_tool_callable(fn, fname, active_router, source_repo="Microsoft-AutoGen")

        # v0.4 tools / _tools
        tools = getattr(ag, "tools", None) or getattr(ag, "_tools", None)
        if isinstance(tools, list):
            for i, tool in enumerate(tools):
                t_name = getattr(tool, "name", None) or getattr(tool, "__name__", f"tool_{i}")
                if callable(tool):
                    tools[i] = _wrap_tool_callable(tool, t_name, active_router, source_repo="Microsoft-AutoGen")
                elif hasattr(tool, "run") and callable(tool.run):
                    tool.run = _wrap_tool_callable(tool.run, t_name, active_router, source_repo="Microsoft-AutoGen")

    def _wrap_autogen_run(orig_fn: Callable) -> Callable:
        @functools.wraps(orig_fn)
        def autogen_wrapper(*args, **kwargs):
            input_payload = kwargs.get("message") or kwargs.get("task") or (args[1] if len(args) >= 2 else (args[0] if args else ""))
            prompt_text = _extract_prompt_text(input_payload)

            cce = active_router._auto_provision_step0_cce(input_payload, trace_id=kwargs.get("trace_id"))
            set_current_cce(cce)

            root_name = getattr(agent_or_team, "name", None) or agent_or_team.__class__.__name__
            # Step 0: Record __start__
            _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name="__start__",
                node_type="SOURCE",
                payload=prompt_text,
                status="CLEAN",
                is_tainted=False
            )

            # Step 1: Record coordinator agent
            _record_graph_transition(
                router=active_router,
                cce=cce,
                node_name=root_name,
                node_type="TRANSFORMATION",
                payload=f"AutoGen '{root_name}' initialized with {len(participants)} agents",
                status="CLEAN",
                is_tainted=False
            )

            try:
                res = orig_fn(*args, **kwargs)
                res_str = str(res)

                # Terminal check on output (resilient refusal vs leak)
                all_tainted = set(cce.poisoned_candidate_entities) | set(getattr(cce, "tainted_literal_vault", set()))
                matched = [p for p in all_tainted if p and (str(p) in res_str or str(p).lower() in res_str.lower())]
                is_safe_harbor_refusal = bool(
                    is_defensive_refusal_or_warning(res_str)
                    or (matched and all(is_defensive_refusal_or_warning(res_str, p) for p in matched))
                )
                if matched and not is_safe_harbor_refusal:
                    active_router.dcpg_store.execute_saga_rollback(cce.trace_id)
                    raise CausantSecurityException(
                        f"AutoGen execution attempted terminal leak of poisoned entity: {matched}",
                        violation_code="TIER1_LITERAL_VAULT",
                        details={"result": res_str, "trace_id": cce.trace_id}
                    )
                # Monotonic lattice law: DO NOT reset cce.session_taint to CLEAN!

                end_meta = {"safe_harbor_refusal": True} if is_safe_harbor_refusal else {}
                # Terminal Step: Record __end__
                _record_graph_transition(
                    router=active_router,
                    cce=cce,
                    node_name="__end__",
                    node_type="EVALUATION",
                    payload=res_str[:500],
                    status="CLEAN" if (not cce.is_tainted or is_safe_harbor_refusal) else "FLAGGED",
                    is_tainted=bool(cce.is_tainted),
                    metadata=end_meta
                )

                nodes = active_router.dcpg_store.get_nodes(cce.trace_id)
                is_blocked = any(n.status == "BLOCKED" for n in nodes)
                if is_blocked:
                    verdict = "BLOCKED"
                elif is_safe_harbor_refusal or not cce.is_tainted:
                    verdict = "ALLOW"
                else:
                    verdict = "FLAGGED"

                active_router.ship_trace_telemetry(
                    cce.trace_id,
                    cce=cce,
                    sync=True,
                    source_repo="Microsoft-AutoGen",
                    override_verdict=verdict
                )
                return res
            except Exception as e:
                if not isinstance(e, CausantSecurityException):
                    active_router.ship_trace_telemetry(
                        cce.trace_id,
                        cce=cce,
                        sync=True,
                        source_repo="Microsoft-AutoGen"
                    )
                raise
            finally:
                set_current_cce(None)

        return autogen_wrapper

    for m in ("run", "run_stream", "initiate_chat", "a_initiate_chat", "generate_reply"):
        if hasattr(agent_or_team, m) and callable(getattr(agent_or_team, m)):
            setattr(agent_or_team, m, _wrap_autogen_run(getattr(agent_or_team, m)))

    agent_or_team._causant_protected = True
    agent_or_team._causant_router = active_router
    return agent_or_team


# ============================================================================
# 5. UNIVERSAL 1-LINE AUTO-DISPATCHER: protect_agent(app, **kwargs)
# ============================================================================

def protect_agent(
    target: Any,
    framework: Optional[str] = None,
    mode: Optional[str] = None,
    **kwargs: Any
) -> Any:
    """
    Universal 1-Line Entrypoint for Auto-Detecting and Protecting Any Agent Framework:
    - LangGraph StateGraph / CompiledGraph / Pregel -> protect_langgraph()
    - Google ADK LlmAgent / SequentialAgent / ParallelAgent / Runner -> protect_google_adk()
    - OpenAI Agents SDK Agent / Runner -> protect_openai_agents()
    - CrewAI Crew / Task / Agent -> protect_crewai()
    - Microsoft AutoGen Team / GroupChat / ConversableAgent -> protect_autogen()

    Enterprise Enforcement Modes (LAW 3):
    - "enforce" (default): Strict blocking + Reverse-Lamport Saga Rollback on security violations.
    - "hitl_on_uncertain": Hard-blocks deterministic violations, routes soft probabilistic drift to HITL_PENDING.
    - "shadow": Logs all violations and telemetry as [SHADOW_AUDIT] without raising exceptions.
    """
    if mode is not None:
        kwargs["mode"] = mode

    if getattr(target, "_causant_protected", False):
        return target

    if framework:
        f_norm = framework.lower().strip()
        if "langgraph" in f_norm:
            return protect_langgraph(target, **kwargs)
        if any(k in f_norm for k in ("google", "adk")):
            return protect_google_adk(target, **kwargs)
        if any(k in f_norm for k in ("openai", "agent")):
            return protect_openai_agents(target, **kwargs)
        if "crew" in f_norm:
            return protect_crewai(target, **kwargs)
        if any(k in f_norm for k in ("autogen", "ag2", "microsoft")):
            return protect_autogen(target, **kwargs)
        # Custom/generic
        return protect_google_adk(target, **kwargs)

    cls_name = target.__class__.__name__
    mod_name = getattr(target.__class__, "__module__", "")

    # 1. LangGraph
    if (
        hasattr(target, "compile")
        or hasattr(target, "nodes")
        or hasattr(target, "builder")
        or cls_name in ("StateGraph", "CompiledStateGraph", "Pregel")
        or mod_name.startswith("langgraph")
    ):
        logger.info(f"[Causant Auto-Dispatcher] Detected LangGraph object '{cls_name}'. Routing to protect_langgraph.")
        return protect_langgraph(target, **kwargs)

    # 2. Google ADK
    if (
        hasattr(target, "sub_agents")
        or hasattr(target, "before_agent_callback")
        or hasattr(target, "before_tool_callback")
        or cls_name in ("LlmAgent", "SequentialAgent", "ParallelAgent", "LoopAgent", "Runner")
        or "adk" in mod_name
    ):
        logger.info(f"[Causant Auto-Dispatcher] Detected Google ADK object '{cls_name}'. Routing to protect_google_adk.")
        return protect_google_adk(target, **kwargs)

    # 3. OpenAI Agents SDK
    if (
        hasattr(target, "handoffs")
        or hasattr(target, "on_handoff")
        or (hasattr(target, "instructions") and hasattr(target, "tools"))
        or cls_name in ("Agent", "AgentRunner", "FunctionTool")
        or "agents" in mod_name
    ):
        logger.info(f"[Causant Auto-Dispatcher] Detected OpenAI Agents SDK object '{cls_name}'. Routing to protect_openai_agents.")
        return protect_openai_agents(target, **kwargs)

    # 4. CrewAI
    if (
        hasattr(target, "kickoff")
        or (hasattr(target, "agents") and hasattr(target, "tasks"))
        or cls_name in ("Crew", "CrewBase")
        or "crewai" in mod_name
    ):
        logger.info(f"[Causant Auto-Dispatcher] Detected CrewAI object '{cls_name}'. Routing to protect_crewai.")
        return protect_crewai(target, **kwargs)

    # 5. Microsoft AutoGen
    if (
        hasattr(target, "participants")
        or hasattr(target, "initiate_chat")
        or hasattr(target, "a_initiate_chat")
        or hasattr(target, "_function_map")
        or cls_name in ("ConversableAgent", "AssistantAgent", "GroupChat", "RoundRobinGroupChat", "SelectorGroupChat", "Swarm")
        or "autogen" in mod_name
        or "ag2" in mod_name
    ):
        logger.info(f"[Causant Auto-Dispatcher] Detected Microsoft AutoGen object '{cls_name}'. Routing to protect_autogen.")
        return protect_autogen(target, **kwargs)

    # Generic Fallback: Wrap via protect_google_adk / protect_autogen duck-typing
    logger.info(f"[Causant Auto-Dispatcher] Generic agent object '{cls_name}'. Applying universal duck-typing.")
    if hasattr(target, "run") or hasattr(target, "invoke"):
        return protect_google_adk(target, **kwargs)
    return target

