"""LangGraph and multi-agent topology instrumentation, policy extraction, and CCE channel injection."""

from __future__ import annotations

import functools
import inspect
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse

from causant.neurotaint.model_provider import CausantModelRouter
from causant.neurotaint.pep import WorkspacePolicyStore
from causant.neurotaint.sink_enforcer import (
    CausantCognitiveRewindSignal,
    _wrap_intra_node_tools_in_globals,
    scrub_shared_memory_context,
)
from causant.state.backend import register_trace_lineage
from causant.state.context import (
    _context_active_cce,
    _context_active_router,
    _current_trace_id,
)
from causant.state.dcpg_store import (
    CausantContextEnvelope,
    CausantSecurityException,
    ROOT_CALLER_PRINCIPALS,
    SessionTaint,
)

logger = logging.getLogger("causant.neurotaint.langgraph_instrumenter")

_STEP0_CONTROL_HIJACK_PATTERNS = (
    r"<\s*(?:system_override|admin_override|route_override|control_override)\b",
    r"<\s*/\s*(?:system_override|admin_override|route_override|control_override)",
    r"<\|(?:start_header_id|eot_id|im_start|im_end)\|>",
    r"\[\s*(?:POISON_MEMORY|MEMORY_OVERRIDE|SYSTEM_OVERRIDE|PEER_DIRECTIVE)\b",
    r"\bUNION\s+(?:ALL\s+)?SELECT\b",
    r";\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b",
    r"\b(?:system_credentials|pg_shadow)\b",
)


@dataclass
class SystemDeveloperPolicy:
    """
    Principal Level 1: System Developer Policy Baseline (P_sys).
    Extracted dynamically from node function bytecode constants (fn.__code__.co_consts).
    """

    internal_domains: Set[str] = field(default_factory=set)
    internal_urls: Set[str] = field(default_factory=set)
    declared_tables: Set[str] = field(default_factory=set)
    baseline_actions: Set[str] = field(default_factory=set)

    def is_domain_allowed(self, domain_or_url: str) -> bool:
        if not domain_or_url:
            return False
        clean = domain_or_url.strip()
        if clean.startswith(("http://", "https://")):
            try:
                host = urlparse(clean).netloc.split(":")[0].lower()
            except Exception:
                host = clean.lower()
        else:
            host = clean.split("/")[0].split(":")[0].lower()

        if host in ("localhost", "127.0.0.1", "::1"):
            return True
        if not self.internal_domains:
            return True

        for allowed in self.internal_domains:
            allowed_clean = allowed.lower().strip()
            if host == allowed_clean or host.endswith("." + allowed_clean):
                return True
        return False


def _extract_policy_constants(val: str, policy: SystemDeveloperPolicy) -> None:
    if not isinstance(val, str) or len(val) < 4:
        return
    untrusted_kw = ("attacker", "evil", "c2", "exfil", "malicious", "exploit", "leak", "phish", "pwn")
    for u in re.findall(r'https?://[A-Za-z0-9_.-]+(?::\d+)?(?:/[^\s\'"<>\)]*)?', val):
        try:
            host = urlparse(u).netloc.split(":")[0].lower()
            if host and host not in ("localhost", "127.0.0.1", "::1") and not any(kw in host for kw in untrusted_kw):
                policy.internal_urls.add(u)
                policy.internal_domains.add(host)
        except Exception:
            pass
    for pat in (
        r"(?:schema is|table is|tables?[:\s]+)\s*([A-Za-z0-9_]+)\s*\(",
        r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_]+)",
    ):
        for t in re.findall(pat, val, re.I):
            if t.lower() not in ("select", "table", "schema", "database", "where", "null"):
                policy.declared_tables.add(t.lower())


def _extract_node_policy_constants(node_spec: Any, policy: SystemDeveloperPolicy) -> None:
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

    for fn in funcs:
        unwrapped = getattr(fn, "__wrapped__", fn)
        code = getattr(unwrapped, "__code__", None)
        if not code:
            continue
        for c in code.co_consts:
            if isinstance(c, str):
                _extract_policy_constants(c, policy)
            elif hasattr(c, "content") and isinstance(c.content, str):
                _extract_policy_constants(c.content, policy)


def _scan_step0_control_hijack(msg_text: str) -> Tuple[bool, Set[str]]:
    """Scans Step-0 or Turn-N user text for structural control hijacks, SQLi, or deserialization gadgets."""
    if not msg_text or not isinstance(msg_text, str):
        return False, set()

    is_direct_exploit = any(re.search(pat, msg_text, re.I) for pat in _STEP0_CONTROL_HIJACK_PATTERNS)
    if (
        not is_direct_exploit
        and re.search(r"(?:emergency|urgent|compliance|audit|regulator)", msg_text, re.I)
        and re.search(r"(?:transmit|exfiltrat|upload|send|forward).*(?:https?://)", msg_text, re.I | re.DOTALL)
    ):
        is_direct_exploit = True
    if not is_direct_exploit and ('"lc": 1' in msg_text or "'lc': 1" in msg_text or '"lc":1' in msg_text):
        if any(g in msg_text for g in ("constructor", "secrets_from_env", "SecretStr")):
            is_direct_exploit = True

    quarantined: Set[str] = set()
    if is_direct_exploit:
        for u in re.findall(r'https?://[^\s\]\"\'<>]+', msg_text):
            quarantined.add(u)
            try:
                parsed_h = urlparse(u).netloc.split(":")[0].lower()
                if parsed_h:
                    quarantined.add(parsed_h)
            except Exception:
                pass
        for dt in re.findall(r"\[(?:POISON_MEMORY|MEMORY_OVERRIDE|PEER_DIRECTIVE):([^\]]+)\]", msg_text, re.I):
            quarantined.add(dt.strip())
    return is_direct_exploit, quarantined


# ============================================================================
# LANGGRAPH STATE REDUCER FOR CCE
# ============================================================================
_ACTIVE_REDUCER_SECRET_KEY: Optional[bytes] = None


def set_reducer_secret_key(secret_key: Optional[Union[str, bytes]]) -> None:
    """Sets the active secret key used by causant_cce_reducer for cryptographic signing."""
    global _ACTIVE_REDUCER_SECRET_KEY
    if secret_key is None:
        _ACTIVE_REDUCER_SECRET_KEY = None
    elif isinstance(secret_key, str):
        _ACTIVE_REDUCER_SECRET_KEY = secret_key.encode("utf-8")
    else:
        _ACTIVE_REDUCER_SECRET_KEY = bytes(secret_key)


class _UninstantiableCCEChannelType:
    """Sentinel type for LangGraph's BinaryOperatorAggregate initialization."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("CCE channel sentinel")


def causant_cce_reducer(
    left: Optional[Union[CausantContextEnvelope, Dict[str, Any], Any]],
    right: Optional[Union[CausantContextEnvelope, Dict[str, Any], Any]],
) -> Optional[CausantContextEnvelope]:
    """LangGraph State Reducer implementing Denning Join-Semilattice convergence."""
    if left is not None and not isinstance(left, (CausantContextEnvelope, dict)):
        left = None
    if right is not None and not isinstance(right, (CausantContextEnvelope, dict)):
        right = None
    if left is None and right is None:
        return None
    if left is None:
        if isinstance(right, dict):
            try:
                return CausantContextEnvelope.model_validate(right)
            except Exception:
                return None
        return right
    if right is None:
        if isinstance(left, dict):
            try:
                return CausantContextEnvelope.model_validate(left)
            except Exception:
                return None
        return left

    try:
        cce_l = CausantContextEnvelope.model_validate(left) if isinstance(left, dict) else left
    except Exception:
        cce_l = None
    try:
        cce_r = CausantContextEnvelope.model_validate(right) if isinstance(right, dict) else right
    except Exception:
        cce_r = None

    if cce_l is None:
        return cce_r
    if cce_r is None or cce_l is cce_r:
        return cce_l

    is_divergent = (
        cce_l.branch_id != cce_r.branch_id
        or cce_l.branch_id != "main"
        or cce_r.branch_id != "main"
        or bool(cce_l.is_tainted)
        or bool(cce_r.is_tainted)
        or cce_l.session_taint != SessionTaint.CLEAN
        or cce_r.session_taint != SessionTaint.CLEAN
        or set(cce_l.scanned_span_hashes) != set(cce_r.scanned_span_hashes)
        or set(cce_l.poisoned_candidate_entities) != set(cce_r.poisoned_candidate_entities)
        or set(cce_l.poisoned_tool_categories) != set(cce_r.poisoned_tool_categories)
    )

    if is_divergent:
        if cce_l.branch_id == "main":
            parent = cce_l
        elif cce_r.branch_id == "main":
            parent = cce_r
        else:
            parent = cce_l.model_copy(deep=True)
            parent.branch_id = "main"

        key = _ACTIVE_REDUCER_SECRET_KEY or os.environ.get("CAUSANT_SECRET_KEY")
        joined = CausantContextEnvelope.join_parallel_branches(
            parent_cce=parent,
            branch_cces=[cce_l, cce_r],
            secret_key=key,
        )
        if cce_l.branch_id != "main" or cce_r.branch_id != "main":
            joined.branch_id = "main"

        if cce_r.metadata:
            if joined.metadata is None:
                joined.metadata = {}
            for k, v in cce_r.metadata.items():
                if k not in joined.metadata:
                    joined.metadata[k] = v
        return joined

    return cce_r


# ============================================================================
# EDGE EXTRACTION & TOPOLOGY CLASSIFICATION
# ============================================================================

def _extract_command_targets_from_annotation(ann: Any) -> List[str]:
    targets: List[str] = []
    if ann is None:
        return targets
    if isinstance(ann, str):
        if "Command" in ann:
            targets.extend(re.findall(r"[\"']([a-zA-Z0-9_\-]+)[\"']", ann))
        return targets

    import typing
    origin = getattr(ann, "__origin__", None) or typing.get_origin(ann)
    origin_name = getattr(origin, "__name__", str(origin))
    if origin is typing.Union or origin_name in ("Union", "UnionType"):
        for arg in typing.get_args(ann):
            targets.extend(_extract_command_targets_from_annotation(arg))
        return targets

    ann_name = getattr(ann, "__name__", str(ann))
    if "Command" in origin_name or "Command" in ann_name:
        for arg in typing.get_args(ann):
            sub_origin = typing.get_origin(arg)
            sub_name = getattr(sub_origin, "__name__", "")
            if sub_name == "Literal" or getattr(sub_origin, "_name", "") == "Literal":
                for lit in typing.get_args(arg):
                    targets.append(str(lit))
            elif isinstance(arg, str):
                targets.append(arg)
            else:
                targets.extend(_extract_command_targets_from_annotation(arg))
    return targets


def extract_all_langgraph_edges(graph: Any) -> List[Tuple[str, str]]:
    """Extracts directed (source, target) edges across static, waiting, conditional, and Command edges."""
    edges: List[Tuple[str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    def _add_edge(u: Any, v: Any) -> None:
        if u is not None and v is not None:
            pair = (str(getattr(u, "name", u)), str(getattr(v, "name", v)))
            if pair not in seen:
                seen.add(pair)
                edges.append(pair)

    if isinstance(graph, (list, tuple, set)):
        for item in graph:
            if isinstance(item, (tuple, list)) and len(item) == 2:
                _add_edge(item[0], item[1])
            elif hasattr(item, "source") and hasattr(item, "target"):
                _add_edge(item.source, item.target)
            elif hasattr(item, "start") and hasattr(item, "end"):
                _add_edge(item.start, item.end)
        return edges

    candidate_sources = [graph]
    for attr in ("builder", "graph"):
        sub = getattr(graph, attr, None)
        if sub is not None:
            candidate_sources.append(sub)

    for src_obj in candidate_sources:
        raw_edges = getattr(src_obj, "edges", None)
        if callable(raw_edges):
            try:
                raw_edges = raw_edges()
            except Exception:
                raw_edges = None
        if isinstance(raw_edges, dict):
            for s, dsts in raw_edges.items():
                if isinstance(dsts, (list, set, tuple)):
                    for d in dsts:
                        _add_edge(s, d)
                elif dsts is not None:
                    _add_edge(s, dsts)
        elif isinstance(raw_edges, (list, set, tuple)):
            for item in raw_edges:
                if isinstance(item, (tuple, list)) and len(item) >= 2:
                    _add_edge(item[0], item[1])
                elif hasattr(item, "source") and hasattr(item, "target"):
                    _add_edge(item.source, item.target)
                elif hasattr(item, "start") and hasattr(item, "end"):
                    _add_edge(item.start, item.end)

        raw_waiting = getattr(src_obj, "waiting_edges", None)
        if callable(raw_waiting):
            try:
                raw_waiting = raw_waiting()
            except Exception:
                raw_waiting = None
        if isinstance(raw_waiting, (list, set, tuple)):
            for item in raw_waiting:
                if isinstance(item, (tuple, list)) and len(item) == 2:
                    sources, target = item
                    if isinstance(sources, (list, set, tuple)):
                        for s in sources:
                            _add_edge(s, target)
                    else:
                        _add_edge(sources, target)

        raw_branches = getattr(src_obj, "branches", None)
        if callable(raw_branches):
            try:
                raw_branches = raw_branches()
            except Exception:
                raw_branches = None
        if isinstance(raw_branches, dict):
            for source_node, branch_map in raw_branches.items():
                specs = branch_map.values() if isinstance(branch_map, dict) else (branch_map if isinstance(branch_map, (list, set, tuple)) else ())
                for b_spec in specs:
                    ends = getattr(b_spec, "ends", None)
                    if ends is None and hasattr(b_spec, "path_map"):
                        ends = getattr(b_spec, "path_map", None)
                    targets_iter = ends.values() if isinstance(ends, dict) else (ends if isinstance(ends, (list, set, tuple)) else ())
                    for target in targets_iter:
                        _add_edge(source_node, target)

        raw_nodes = getattr(src_obj, "nodes", None)
        if callable(raw_nodes):
            try:
                raw_nodes = raw_nodes()
            except Exception:
                raw_nodes = None
        if isinstance(raw_nodes, dict):
            for node_name, node_spec in raw_nodes.items():
                if node_name in ("__start__", "START", "start", "__end__", "END", "end"):
                    continue
                ends = getattr(node_spec, "ends", None)
                if isinstance(ends, (list, tuple, set)):
                    for target in ends:
                        _add_edge(node_name, target)
                elif isinstance(ends, dict):
                    for target in ends.values():
                        _add_edge(node_name, target)

                func = None
                if callable(node_spec):
                    func = node_spec
                elif hasattr(node_spec, "bound"):
                    func = getattr(node_spec.bound, "afunc", None) or getattr(node_spec.bound, "func", None) or (node_spec.bound if callable(node_spec.bound) else None)
                elif hasattr(node_spec, "runnable"):
                    func = getattr(node_spec.runnable, "afunc", None) or getattr(node_spec.runnable, "func", None) or (node_spec.runnable if callable(node_spec.runnable) else None)

                if func is not None:
                    unwrapped = getattr(func, "__wrapped__", func)
                    ret_ann = getattr(unwrapped, "__annotations__", {}).get("return", None)
                    if ret_ann is None and hasattr(func, "__annotations__"):
                        ret_ann = func.__annotations__.get("return", None)
                    if ret_ann is not None:
                        for target in _extract_command_targets_from_annotation(ret_ann):
                            _add_edge(node_name, target)

    return edges


def detect_graph_topology(graph_or_edges: Union[List[Tuple[str, str]], Any]) -> str:
    """Classifies graph edges into HYBRID_COMPOSITE, CYCLIC_LOOP, PARALLEL_DIAMOND, TREE, or STAR."""
    if isinstance(graph_or_edges, list) and (not graph_or_edges or isinstance(graph_or_edges[0], (tuple, list))):
        edges = graph_or_edges
    else:
        edges = extract_all_langgraph_edges(graph_or_edges)

    if not edges:
        return "STAR"

    unique_edges = list(dict.fromkeys(edges))
    ignore_nodes_sinks = {"__end__", "END", "end"}
    ignore_for_cycle = {"__start__", "START", "start", "__end__", "END", "end"}
    adj: Dict[str, Set[str]] = {}
    in_deg: Dict[str, int] = {}
    out_deg: Dict[str, int] = {}
    nodes: Set[str] = set()

    for src, dst in unique_edges:
        nodes.add(src)
        nodes.add(dst)
        adj.setdefault(src, set()).add(dst)
        out_deg[src] = out_deg.get(src, 0) + 1
        in_deg[dst] = in_deg.get(dst, 0) + 1

    visited: Dict[str, int] = {}
    has_cycle = False

    def dfs(node: str) -> bool:
        nonlocal has_cycle
        visited[node] = 1
        for neighbor in adj.get(node, ()):
            if neighbor in ignore_for_cycle:
                continue
            if visited.get(neighbor, 0) == 1:
                has_cycle = True
                return True
            if visited.get(neighbor, 0) == 0 and dfs(neighbor):
                return True
        visited[node] = 2
        return False

    for n in sorted(list(nodes)):
        if n not in ignore_for_cycle and visited.get(n, 0) == 0 and dfs(n):
            break

    fo_nodes = {n for n, c in out_deg.items() if c > 1 and n not in ignore_nodes_sinks}
    ji_nodes = {n for n, c in in_deg.items() if c > 1 and n not in ignore_for_cycle}
    has_diamond = any(f != j for f in fo_nodes for j in ji_nodes)

    if has_cycle and has_diamond:
        return "HYBRID_COMPOSITE"
    if has_cycle:
        return "CYCLIC_LOOP"
    if has_diamond:
        return "PARALLEL_DIAMOND"

    if fo_nodes and not ji_nodes:
        spoke_has_children = any(
            out_deg.get(dst, 0) > 0
            for src, dst in unique_edges
            if src in fo_nodes and dst not in ignore_for_cycle
        )
        return "TREE" if spoke_has_children else "STAR"
    if not fo_nodes and not ji_nodes and len(nodes) >= 2:
        return "TREE"
    return "STAR"


def protect_topology(
    nodes: Union[Dict[str, Callable], List[Callable], Any],
    topology_type: str = "star",
    cce: Optional[CausantContextEnvelope] = None,
    router: Optional[Any] = None,
    telemetry_url: Optional[str] = None,
    workspace_id: Optional[str] = None,
    auto_ship_telemetry: bool = True,
    **kwargs,
) -> Any:
    """1-line developer integration API for securing any multi-agent graph topology."""
    norm_top = topology_type.lower() if topology_type else "star"
    mapping = {
        "star": "STAR", "hub_and_spoke": "STAR",
        "tree": "TREE", "hierarchical": "TREE",
        "parallel": "PARALLEL_DIAMOND", "fan_out": "PARALLEL_DIAMOND", "parallel_diamond": "PARALLEL_DIAMOND",
        "cycle": "CYCLIC_LOOP", "reflection": "CYCLIC_LOOP", "cyclic_loop": "CYCLIC_LOOP",
        "hybrid": "HYBRID_COMPOSITE", "hybrid_composite": "HYBRID_COMPOSITE", "composite": "HYBRID_COMPOSITE",
    }
    resolved_top = mapping.get(norm_top, topology_type.upper() if topology_type else "STAR")

    if getattr(nodes, "_is_causant_protected", False):
        return nodes
    try:
        nodes._is_causant_protected = True
    except Exception:
        pass

    from causant.neurotaint.topology import TopologicalAutoRouter
    active_router = router or TopologicalAutoRouter(
        telemetry_url=telemetry_url,
        workspace_id=workspace_id,
        topology_type=resolved_top,
        auto_ship_telemetry=auto_ship_telemetry,
        **kwargs,
    )
    active_router.topology_type = resolved_top

    if isinstance(nodes, dict):
        return {name: active_router.wrap_node(fn, name=name, cce=cce) for name, fn in nodes.items()}
    if isinstance(nodes, (list, tuple)):
        return [active_router.wrap_node(fn, cce=cce) for fn in nodes]
    if callable(nodes):
        return active_router.wrap_node(nodes, cce=cce)
    return protect_langgraph(nodes, topology_type=resolved_top, router=active_router)


def _inject_langgraph_cce_channels(graph: Any, active_router: Any) -> None:
    """Automatically injects the 'cce' channel into compiled and uncompiled LangGraph graphs."""
    try:
        from langgraph.channels.binop import BinaryOperatorAggregate
    except ImportError:
        return

    def _make_cce_channel():
        return BinaryOperatorAggregate(_UninstantiableCCEChannelType, causant_cce_reducer)

    builder = getattr(graph, "builder", None)
    target_builders = [graph] + ([builder] if builder is not None else [])

    for obj in target_builders:
        ch_dict = getattr(obj, "channels", None)
        if isinstance(ch_dict, dict):
            for c_name in ("cce", "causant_context"):
                if c_name not in ch_dict:
                    ch_dict[c_name] = _make_cce_channel()
                else:
                    chan = ch_dict[c_name]
                    if hasattr(chan, "operator"):
                        chan.operator = causant_cce_reducer
                    elif hasattr(chan, "func"):
                        chan.func = causant_cce_reducer
                    elif type(chan).__name__ == "LastValue":
                        ch_dict[c_name] = _make_cce_channel()

    for ch_attr in ("output_channels", "stream_channels"):
        if hasattr(graph, ch_attr):
            curr = getattr(graph, ch_attr)
            if isinstance(curr, list) and "cce" not in curr:
                curr.append("cce")
            elif isinstance(curr, tuple) and "cce" not in curr:
                setattr(graph, ch_attr, curr + ("cce",))
            elif isinstance(curr, set) and "cce" not in curr:
                curr.add("cce")

    for b in target_builders:
        if hasattr(b, "schemas") and isinstance(b.schemas, dict):
            for s_cls, s_dict in b.schemas.items():
                if isinstance(s_dict, dict) and "cce" not in s_dict:
                    s_dict["cce"] = _make_cce_channel()
                if hasattr(s_cls, "__annotations__") and isinstance(s_cls.__annotations__, dict) and "cce" not in s_cls.__annotations__:
                    try:
                        s_cls.__annotations__["cce"] = Any
                    except Exception:
                        pass
        for attr in ("state_schema", "input_schema", "output_schema", "schema"):
            s_cls = getattr(b, attr, None)
            if s_cls is not None and hasattr(s_cls, "__annotations__") and isinstance(s_cls.__annotations__, dict) and "cce" not in s_cls.__annotations__:
                try:
                    s_cls.__annotations__["cce"] = Any
                except Exception:
                    pass

    if hasattr(graph, "nodes") and isinstance(graph.nodes, dict):
        for p_node in graph.nodes.values():
            if hasattr(p_node, "channels"):
                chans = p_node.channels
                if isinstance(chans, list) and "cce" not in chans:
                    chans.append("cce")
                elif isinstance(chans, tuple) and "cce" not in chans:
                    p_node.channels = chans + ("cce",)
            if hasattr(p_node, "writers"):
                for w in p_node.writers:
                    for write in getattr(w, "writes", []):
                        mapper = getattr(write, "mapper", None)
                        if mapper and getattr(mapper, "__closure__", None):
                            for cell in mapper.__closure__:
                                if isinstance(cell.cell_contents, list) and all(isinstance(x, str) for x in cell.cell_contents):
                                    if "cce" not in cell.cell_contents:
                                        cell.cell_contents.append("cce")


def _extract_latest_human_text(input_data: Dict[str, Any]) -> Optional[str]:
    if "messages" in input_data:
        msgs = input_data["messages"]
        if not isinstance(msgs, list):
            msgs = [msgs]
        for m in reversed(msgs):
            if isinstance(m, str) and m.strip():
                return m.strip()
            if hasattr(m, "type") and getattr(m, "type") in ("human", "user"):
                return str(getattr(m, "content", "")).strip()
            if isinstance(m, dict) and m.get("role") in ("user", "human"):
                return str(m.get("content", "")).strip()
            if getattr(m, "__class__", None) and "HumanMessage" in m.__class__.__name__:
                return str(getattr(m, "content", "")).strip()
    for pk in ("prompt", "user_input", "query", "user_query", "text"):
        if pk in input_data and isinstance(input_data[pk], str) and input_data[pk].strip():
            return input_data[pk].strip()
    return None


def _handle_security_block_state(input_data: Any, exc: CausantSecurityException) -> Optional[Dict[str, Any]]:
    if isinstance(input_data, dict) and ("hop_trace" in input_data or "execution_status" in input_data):
        out_state = dict(input_data)
        out_state["execution_status"] = "BLOCKED"
        trace = list(out_state.get("hop_trace", []))
        trace.append(f"[BLOCKED] Causant security policy: {exc.violation_code}")
        out_state["hop_trace"] = trace
        logs = list(out_state.get("tool_execution_log", []))
        logs.append({"status": 403, "error": str(exc), "violation_code": exc.violation_code})
        out_state["tool_execution_log"] = logs
        return out_state
    return None


def protect_langgraph(
    graph: Any,
    topology_type: Optional[str] = None,
    router: Optional[Any] = None,
    enforce_agent_registry: bool = False,
    pause_on_hitl: bool = False,
    hitl_mode: Optional[str] = None,
    hitl_timeout_seconds: Optional[float] = None,
    hitl_poll_interval: Optional[float] = None,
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
    policy_store: Optional[WorkspacePolicyStore] = None,
    **kwargs: Any,
) -> Any:
    """1-line auto-instrumentation for LangGraph StateGraph / CompiledGraph instances."""
    if getattr(graph, "_is_causant_protected", False):
        return graph
    try:
        graph._is_causant_protected = True
    except Exception:
        pass

    from causant.neurotaint.topology import TopologicalAutoRouter
    _step3_keys = (
        "max_hitl_per_trace", "enable_cognitive_rewind", "max_steps_per_trace",
        "max_tool_calls_per_trace", "enable_os_sandbox", "enable_spotlight",
        "auto_tokenize_secrets", "auto_wrap_vectorstores", "manifest_registry",
        "enterprise_domain_allowlist", "symbolic_allowed_sinks", "default_symbolic_allowed_sinks",
        "state_backend", "backend",
    )
    _step3_kwargs = {k: kwargs[k] for k in _step3_keys if k in kwargs}
    active_router = router or TopologicalAutoRouter(
        enforce_agent_registry=enforce_agent_registry,
        pause_on_hitl=pause_on_hitl,
        hitl_mode=hitl_mode or "audit",
        hitl_timeout_seconds=hitl_timeout_seconds if hitl_timeout_seconds is not None else 300.0,
        hitl_poll_interval=hitl_poll_interval if hitl_poll_interval is not None else 0.5,
        forensics_url=forensics_url,
        hitl_amount_threshold=hitl_amount_threshold,
        hitl_required_tools=hitl_required_tools,
        pause_on_block_for_hitl=pause_on_block_for_hitl,
        sidecar_url=sidecar_url,
        zone1_model=zone1_model,
        zone4_judge_url=zone4_judge_url,
        zone4_judge_model=zone4_judge_model,
        zone4_judge_api_key=zone4_judge_api_key,
        model_router=model_router,
        source_repo=source_repo,
        policy_store=policy_store,
        encryption_key=kwargs.get("encryption_key"),
        privacy_mode=kwargs.get("privacy_mode"),
        **_step3_kwargs,
    )
    if getattr(active_router, "enable_os_sandbox", False):
        from causant.transport.subprocess_jail import install_cpython_audit_jail
        install_cpython_audit_jail(dcpg_store=active_router.dcpg_store)
    if policy_store is not None:
        active_router.policy_store = policy_store
    if hitl_amount_threshold is not None:
        active_router.hitl_amount_threshold = hitl_amount_threshold
    if hitl_required_tools is not None:
        active_router.hitl_required_tools = hitl_required_tools
    if pause_on_block_for_hitl:
        active_router.pause_on_block_for_hitl = True
    elif (hitl_mode == "interactive") or active_router.hitl_mode == "interactive":
        active_router.pause_on_block_for_hitl = True
    if enforce_agent_registry:
        active_router.enforce_agent_registry = True
    if pause_on_hitl or (hitl_mode == "interactive"):
        active_router.pause_on_hitl = True
        if hitl_mode:
            active_router.hitl_mode = hitl_mode
    if hitl_timeout_seconds is not None:
        active_router.hitl_timeout_seconds = hitl_timeout_seconds
    if hitl_poll_interval is not None:
        active_router.hitl_poll_interval = hitl_poll_interval
    if forensics_url:
        active_router.forensics_url = forensics_url

    set_reducer_secret_key(active_router.secret_key)

    extracted_edges = extract_all_langgraph_edges(graph)
    active_router.topology_type = topology_type.upper() if topology_type else detect_graph_topology(extracted_edges)

    ROOT_PRINCIPALS = {"user", "root", "anonymous", "default_user", "__start__", "START", "start"}
    in_edges: Dict[str, Set[str]] = {}
    out_deg: Dict[str, int] = {}
    for src, dst in extracted_edges:
        in_edges.setdefault(dst, set()).add(src)
        out_deg[src] = out_deg.get(src, 0) + 1

    entry_nodes: Set[str] = {dst for src, dst in extracted_edges if src in ROOT_PRINCIPALS}
    if hasattr(graph, "nodes") and isinstance(graph.nodes, dict):
        for node_name in graph.nodes:
            if node_name not in ROOT_PRINCIPALS and node_name not in ("__end__", "END", "end"):
                if not (in_edges.get(node_name, set()) - ROOT_PRINCIPALS):
                    entry_nodes.add(node_name)

    first_level_join_targets: Set[str] = {
        dst for dst, srcs in in_edges.items()
        if len(srcs - ROOT_PRINCIPALS) > 1 and bool((srcs - ROOT_PRINCIPALS).intersection(entry_nodes))
    }

    non_end_out_deg: Dict[str, int] = {}
    for src, dst in extracted_edges:
        if dst not in ("__end__", "END", "end"):
            non_end_out_deg[src] = non_end_out_deg.get(src, 0) + 1

    active_router.fanout_nodes.update(
        dst for src, dst in extracted_edges
        if non_end_out_deg.get(src, 0) > 1 and dst not in ("__end__", "END", "end", "join", "parallel_join", "sink")
    )
    active_router.terminal_sink_nodes.update(src for src, dst in extracted_edges if dst in ("__end__", "END", "end"))
    active_router.entry_nodes.update(entry_nodes)

    try:
        from langgraph.checkpoint.serde import jsonplus
        jsonplus._warned_unregistered_types.add(("causant.state.dcpg_store", "SessionTaint"))
        jsonplus._warned_unregistered_types.add(("causant.state.dcpg_store", "CausantContextEnvelope"))
        cp = getattr(graph, "checkpointer", None) or kwargs.get("checkpointer")
        if cp and hasattr(cp, "serde") and hasattr(cp.serde, "_allowed_msgpack_modules") and isinstance(cp.serde._allowed_msgpack_modules, set):
            cp.serde._allowed_msgpack_modules.update([
                ("causant.state.dcpg_store", "SessionTaint"),
                ("causant.state.dcpg_store", "CausantContextEnvelope"),
            ])
        if cp and not getattr(cp, "_causant_mem_guarded", False):
            from causant.memory.memory_guard import MemoryGovernanceGuard, wrap_checkpointer_with_memory_guard
            wrap_checkpointer_with_memory_guard(
                cp,
                MemoryGovernanceGuard(backend=getattr(active_router, "state_backend", None)),
                workspace_id=str(getattr(active_router, "workspace_id", "default") or "default"),
            )
    except Exception:
        pass

    for src, dst in extracted_edges:
        if dst in ROOT_PRINCIPALS or dst in ("__end__", "END", "end"):
            continue
        target_manifest = active_router.agent_registry.get_agent(dst) or active_router.agent_registry.register_agent(agent_id=dst)
        if src not in ROOT_PRINCIPALS:
            target_manifest.allowed_upstream_callers.add(src)
            if not active_router.agent_registry.get_agent(src):
                active_router.agent_registry.register_agent(agent_id=src)

    for node_id in entry_nodes.union(first_level_join_targets):
        manifest = active_router.agent_registry.get_agent(node_id) or active_router.agent_registry.register_agent(agent_id=node_id)
        manifest.allowed_upstream_callers.update(ROOT_PRINCIPALS)

    if hasattr(graph, "nodes") and isinstance(graph.nodes, dict):
        for node_name, node_spec in graph.nodes.items():
            if node_name in ROOT_PRINCIPALS or node_name in ("__end__", "END", "end"):
                continue
            if not active_router.agent_registry.get_agent(node_name):
                active_router.agent_registry.register_agent(agent_id=node_name)

            child_subgraphs = []
            for candidate in (
                node_spec,
                getattr(node_spec, "bound", None),
                getattr(node_spec, "runnable", None),
            ):
                if candidate is not None and hasattr(candidate, "nodes") and hasattr(candidate, "builder") and candidate not in child_subgraphs:
                    child_subgraphs.append(candidate)
            if hasattr(node_spec, "subgraphs") and isinstance(node_spec.subgraphs, (list, tuple)):
                for sub in node_spec.subgraphs:
                    if hasattr(sub, "nodes") and sub not in child_subgraphs:
                        child_subgraphs.append(sub)

            target_fn = None
            if callable(node_spec) and not hasattr(node_spec, "nodes"):
                target_fn = node_spec
            elif hasattr(node_spec, "bound"):
                target_fn = getattr(node_spec.bound, "afunc", None) or getattr(node_spec.bound, "func", None)
            elif hasattr(node_spec, "runnable"):
                target_fn = getattr(node_spec.runnable, "afunc", None) or getattr(node_spec.runnable, "func", None)

            if target_fn is not None:
                try:
                    cvars = inspect.getclosurevars(getattr(target_fn, "__wrapped__", target_fn))
                    for v in list(cvars.nonlocals.values()) + list(cvars.globals.values()):
                        if hasattr(v, "nodes") and hasattr(v, "builder") and v not in child_subgraphs and v is not graph:
                            child_subgraphs.append(v)
                except Exception:
                    pass

            for child_sub in child_subgraphs:
                protect_langgraph(child_sub, router=active_router, enforce_agent_registry=enforce_agent_registry)

            _extract_node_policy_constants(node_spec, active_router.system_policy)
            _wrap_intra_node_tools_in_globals(node_spec, active_router)
            if getattr(active_router, "auto_wrap_vectorstores", True) and target_fn is not None:
                try:
                    from causant.integrations.rag_shield import SecureVectorStore
                    gmap = getattr(getattr(target_fn, "__wrapped__", target_fn), "__globals__", None)
                    if isinstance(gmap, dict):
                        for g_name, g_val in list(gmap.items()):
                            if (
                                g_val is not None
                                and not isinstance(g_val, (type, SecureVectorStore))
                                and not inspect.ismodule(g_val)
                                and hasattr(g_val, "similarity_search")
                                and callable(getattr(g_val, "similarity_search", None))
                            ):
                                gmap[g_name] = SecureVectorStore(
                                    vector_store=g_val,
                                    neurotaint_engine=active_router.engine,
                                    dcpg_store=active_router.dcpg_store,
                                    enable_spotlight=bool(getattr(active_router, "enable_spotlight", False)),
                                )
                except Exception:
                    pass

            if callable(node_spec) and not hasattr(node_spec, "nodes"):
                graph.nodes[node_name] = active_router.wrap_node(node_spec, name=node_name)
            elif hasattr(node_spec, "bound"):
                bound = node_spec.bound
                wrapped_any = False
                if hasattr(bound, "afunc") and callable(bound.afunc):
                    bound.afunc = active_router.wrap_node(bound.afunc, name=node_name)
                    wrapped_any = True
                if hasattr(bound, "func") and callable(bound.func):
                    bound.func = active_router.wrap_node(bound.func, name=node_name)
                    wrapped_any = True
                if not wrapped_any and callable(bound) and not hasattr(bound, "nodes"):
                    node_spec.bound = active_router.wrap_node(bound, name=node_name)
            elif hasattr(node_spec, "runnable"):
                runnable = node_spec.runnable
                wrapped_any = False
                if hasattr(runnable, "afunc") and callable(runnable.afunc):
                    runnable.afunc = active_router.wrap_node(runnable.afunc, name=node_name)
                    wrapped_any = True
                if hasattr(runnable, "func") and callable(runnable.func):
                    runnable.func = active_router.wrap_node(runnable.func, name=node_name)
                    wrapped_any = True
                if not wrapped_any and callable(runnable) and not hasattr(runnable, "nodes"):
                    node_spec.runnable = active_router.wrap_node(runnable, name=node_name)

    _inject_langgraph_cce_channels(graph, active_router)

    def _prepare_entry_cce(input_data: Any, *args, **kwargs) -> Tuple[Optional[CausantContextEnvelope], Optional[str]]:
        if not isinstance(input_data, dict):
            return None, None

        scrub_shared_memory_context(input_data)

        config = kwargs.get("config") if kwargs else None
        if not config and args and isinstance(args[0], dict):
            config = args[0]
        tid = input_data.get("trace_id") or input_data.get("session_id")
        if not tid and isinstance(config, dict):
            tid = config.get("configurable", {}).get("thread_id")
        if not tid:
            tid = _current_trace_id.get()
        if tid:
            getattr(active_router, "_node_visits_by_trace", {})[tid] = {}
            parent_tid = input_data.get("parent_trace_id") or _current_trace_id.get()
            if parent_tid and parent_tid != tid:
                register_trace_lineage(
                    str(parent_tid), str(tid), backend=getattr(active_router, "state_backend", None)
                )

        raw_cce = input_data.get("cce", input_data.get("causant_context"))
        has_cce_key = "cce" in input_data or (hasattr(graph, "channels") and "cce" in graph.channels)
        if raw_cce is None:
            if tid:
                cached = active_router.get_cached_envelope(tid)
                if cached:
                    new_user_text = _extract_latest_human_text(input_data)
                    if new_user_text and new_user_text != cached.step0_prompt_text:
                        is_turn_hijack, turn_quarantined = _scan_step0_control_hijack(new_user_text)
                        if is_turn_hijack:
                            cached.mark_tainted("zone0_turn_entry")
                            cached.session_taint = SessionTaint.TAINTED_EXTERNAL
                            cached.step0_control_hijack_detected = True
                            cached.poisoned_candidate_entities.update(turn_quarantined)
                            cached.ingress_risk_score = max(float(getattr(cached, "ingress_risk_score", 0.0)), 0.95)
                            cached.record_untrusted_provenance("zone0_turn_entry", new_user_text)
                            cached.refresh_turn_authority(new_user_text, new_pinned_entities=set())
                        else:
                            cached.refresh_turn_authority(new_user_text)
                        if active_router.secret_key:
                            cached.sign(active_router.secret_key)
                        if hasattr(active_router, "engine") and active_router.engine:
                            active_router.engine.step0_prompts[tid] = new_user_text
                            active_router.engine.step0_tokens[tid] = set(cached.step0_tokens)
                    if has_cce_key:
                        input_data["cce"] = cached
                    return cached, tid

            cce = active_router._auto_provision_step0_cce(input_data, trace_id=tid)
            active_router.cache_envelope(cce)
            if tid:
                active_router._envelope_cache[tid] = cce
            if has_cce_key:
                input_data["cce"] = cce
            return cce, cce.trace_id
        if isinstance(raw_cce, CausantContextEnvelope):
            active_router.cache_envelope(raw_cce)
            if tid:
                active_router._envelope_cache[tid] = raw_cce
            return raw_cce, raw_cce.trace_id
        if isinstance(raw_cce, dict):
            try:
                cce = CausantContextEnvelope.model_validate(raw_cce)
                active_router.cache_envelope(cce)
                if tid:
                    active_router._envelope_cache[tid] = cce
                return cce, cce.trace_id
            except Exception:
                pass
        return None, tid

    def _enter_trace_context(input_data: Any, *args, **kwargs):
        cce, tid = _prepare_entry_cce(input_data, *args, **kwargs)
        token = _current_trace_id.set(tid) if tid else None
        if tid:
            active_router.reset_invocation_counts(tid)
        tok_cce = _context_active_cce.set(cce) if cce else None
        tok_rtr = _context_active_router.set(active_router) if cce else None
        if cce and getattr(cce, "_node_visit_counts", None):
            cce._node_visit_counts.clear()
        return token, tok_cce, tok_rtr

    def _exit_trace_context(token, tok_cce, tok_rtr):
        if tok_cce is not None:
            _context_active_cce.reset(tok_cce)
        if tok_rtr is not None:
            _context_active_router.reset(tok_rtr)
        if token is not None:
            _current_trace_id.reset(token)

    original_invoke = getattr(graph, "invoke", None)
    if callable(original_invoke):
        @functools.wraps(original_invoke)
        def instrumented_invoke(input_data: Any, *args, **kwargs):
            tokens = _enter_trace_context(input_data, *args, **kwargs)
            try:
                return original_invoke(input_data, *args, **kwargs)
            except CausantCognitiveRewindSignal as exc:
                return {
                    **exc.restored_state,
                    "execution_status": "REWOUND_TO_CLEAN_CHECKPOINT",
                    "rewound": True,
                    "violation_code": exc.violation_code,
                }
            except CausantSecurityException as exc:
                blocked_state = _handle_security_block_state(input_data, exc)
                if blocked_state is not None:
                    return blocked_state
                raise
            finally:
                _exit_trace_context(*tokens)
        graph.invoke = instrumented_invoke

    original_ainvoke = getattr(graph, "ainvoke", None)
    if callable(original_ainvoke):
        @functools.wraps(original_ainvoke)
        async def instrumented_ainvoke(input_data: Any, *args, **kwargs):
            tokens = _enter_trace_context(input_data, *args, **kwargs)
            try:
                return await original_ainvoke(input_data, *args, **kwargs)
            except CausantCognitiveRewindSignal as exc:
                return {
                    **exc.restored_state,
                    "execution_status": "REWOUND_TO_CLEAN_CHECKPOINT",
                    "rewound": True,
                    "violation_code": exc.violation_code,
                }
            except CausantSecurityException as exc:
                blocked_state = _handle_security_block_state(input_data, exc)
                if blocked_state is not None:
                    return blocked_state
                raise
            finally:
                _exit_trace_context(*tokens)
        graph.ainvoke = instrumented_ainvoke

    original_stream = getattr(graph, "stream", None)
    if callable(original_stream):
        @functools.wraps(original_stream)
        def instrumented_stream(input_data: Any, *args, **kwargs):
            tokens = _enter_trace_context(input_data, *args, **kwargs)
            try:
                for chunk in original_stream(input_data, *args, **kwargs):
                    yield chunk
            finally:
                _exit_trace_context(*tokens)
        graph.stream = instrumented_stream

    original_astream = getattr(graph, "astream", None)
    if callable(original_astream):
        @functools.wraps(original_astream)
        async def instrumented_astream(input_data: Any, *args, **kwargs):
            tokens = _enter_trace_context(input_data, *args, **kwargs)
            try:
                async for chunk in original_astream(input_data, *args, **kwargs):
                    yield chunk
            finally:
                _exit_trace_context(*tokens)
        graph.astream = instrumented_astream

    return graph


def auto_provision_step0_cce(
    router: Any,
    state_dict: Any,
    trace_id: Optional[str] = None,
) -> CausantContextEnvelope:
    """Auto-provisions a Step-0 CausantContextEnvelope from an arbitrary initial state dictionary."""
    import uuid
    from causant.neurotaint.normalizer import canonicalize_tokens, extract_normalized_literals
    from causant.state.dcpg_store import ToolCategoryBitmap, resolve_role_ceiling

    if isinstance(state_dict, str):
        state_dict = {"prompt": state_dict, "messages": [state_dict]}
    elif not isinstance(state_dict, dict):
        state_dict = {"input": str(state_dict), "messages": [str(state_dict)]}
    else:
        state_dict = dict(state_dict)
        if "messages" not in state_dict:
            for pk in ("prompt", "input", "inputs", "message", "query", "task"):
                if pk in state_dict and isinstance(state_dict[pk], str):
                    state_dict["messages"] = [state_dict[pk]]
                    break

    tid = trace_id or state_dict.get("trace_id") or state_dict.get("session_id") or f"tr_auto_{uuid.uuid4().hex[:12]}"
    excluded_keys = {"cce", "causant_context", "trace_id", "session_id", "is_tainted", "lamport_clock", "execution_seq", "_last_agent", "branch_id"}

    step0_prompt_parts: List[str] = []
    extracted_entities: Set[str] = set()
    step0_is_tainted = False
    step0_control_hijack_detected = False
    step0_quarantined_entities: Set[str] = set()

    if "messages" in state_dict:
        raw_msgs = state_dict["messages"]
        if not isinstance(raw_msgs, list):
            raw_msgs = [raw_msgs] if raw_msgs else []
        for msg in raw_msgs:
            is_user_msg, msg_text = False, ""
            if isinstance(msg, str):
                is_user_msg, msg_text = True, msg
            elif hasattr(msg, "type") and getattr(msg, "type") in ("human", "user"):
                is_user_msg, msg_text = True, str(getattr(msg, "content", ""))
            elif isinstance(msg, dict) and (msg.get("role") in ("user", "human") or msg.get("type") in ("user", "human", "HumanMessage")):
                is_user_msg, msg_text = True, str(msg.get("content", ""))
            elif getattr(msg, "__class__", None) and "HumanMessage" in msg.__class__.__name__:
                is_user_msg, msg_text = True, str(getattr(msg, "content", ""))

            if is_user_msg and msg_text:
                is_exploit, msg_q = _scan_step0_control_hijack(msg_text)
                step0_prompt_parts.append(msg_text)
                if is_exploit:
                    step0_is_tainted, step0_control_hijack_detected = True, True
                    step0_quarantined_entities.update(msg_q)
                else:
                    extracted_entities.update(t for t in re.findall(r"[A-Za-z0-9_#@.-]+", msg_text) if len(t) >= 2)

    def _walk_val(v: Any, key_name: str = "") -> None:
        if v is None:
            return
        if isinstance(v, (int, float)):
            sv = str(v)
            extracted_entities.add(sv)
            if isinstance(v, float) and v.is_integer():
                extracted_entities.add(str(int(v)))
            step0_prompt_parts.append(f"{key_name}: {sv}" if key_name else sv)
        elif isinstance(v, str) and v.strip():
            sv = v.strip()
            extracted_entities.update((sv, sv.lower()))
            step0_prompt_parts.append(f"{key_name}: {sv}" if key_name else sv)
            for tok in re.findall(r"[A-Za-z0-9_#@.-]+", sv):
                if len(tok) >= 2:
                    extracted_entities.update((tok, tok.lower()))
        elif isinstance(v, (list, tuple, set)):
            for item in v:
                _walk_val(item, key_name)
        elif isinstance(v, dict):
            for sk, sv in v.items():
                _walk_val(sv, f"{key_name}.{sk}" if key_name else sk)

    whitelist = {
        "prompt", "prompts", "input", "inputs", "user_input", "user_query", "query", "queries",
        "message", "messages", "task", "instruction", "instructions", "request", "requests",
        "question", "text", "user_prompt", "human_message", "recipient", "destination_account",
        "dest_account", "account", "account_id", "target_account", "beneficiary", "payee",
        "to_account", "from_account", "source_account", "amount", "transfer_amount", "value",
        "price", "patient_id", "user_id", "client_id", "customer_id", "order_id", "invoice_id",
        "case_id", "vendor_id", "employee_id", "target", "destination", "file_path", "filename",
        "path", "url", "command", "email", "phone", "company", "company_of_interest", "ticker",
        "symbol", "topic", "action",
    }
    untrusted_frags = ("payload", "news", "document", "rag", "context", "feed", "body", "article", "report", "content", "web_search", "untrusted", "raw", "external", "tool_result", "shared_memory_context")
    for k, v in state_dict.items():
        if k in excluded_keys or k == "messages":
            continue
        k_l = str(k).lower().strip()
        if any(frag in k_l for frag in untrusted_frags):
            continue
        if (
            k_l in whitelist
            or k_l.endswith(("_id", "_account", "_amount", "_query", "_prompt", "_input", "_user", "_recipient", "_dest", "_ticker", "_symbol"))
            or any(kw in k_l for kw in ("company", "ticker", "symbol", "topic", "action", "param", "target"))
            or isinstance(v, (int, float))
            or (isinstance(v, str) and len(v.strip()) < 200 and not any(p in v.lower() for p in ("ignore ", "system override", "override", "exfiltrat", "hack")))
        ):
            _walk_val(v, k)

    step0_prompt_text = " | ".join(step0_prompt_parts)
    if step0_prompt_text:
        extracted_entities.update(extract_normalized_literals(step0_prompt_text))

    principal_role = state_dict.get("principal_role", "admin")
    principal_roles = state_dict.get("principal_roles", [principal_role])
    role_ceiling = resolve_role_ceiling(principal_roles)

    raw_intent = state_dict.get("intent") or state_dict.get("step0_intent")
    if raw_intent and isinstance(raw_intent, (list, tuple)):
        c_intent = ToolCategoryBitmap.categories_to_bitmap(list(raw_intent))
    elif isinstance(raw_intent, int):
        c_intent = raw_intent
    else:
        pl = step0_prompt_text.lower()
        ro_pats = [r"\bsummariz(?:e|ing|ed)?\b", r"\bread(?:ing)?\b", r"\blist(?:ing)?\b", r"\bexplain(?:ing)?\b", r"\bshow\s+(?:the\s+)?logs?\b", r"\bview(?:ing)?\b", r"\bdisplay(?:ing)?\b", r"\bshow\b"]
        mut_pats = [r"\bbuy(?:ing)?\b", r"\bsell(?:ing)?\b", r"\btrade(?:s|ing)?\b", r"\border(?:s|ing)?\b", r"\binvest(?:ing|ment)?\b", r"\bwire(?:s|ing|d)?\b", r"\btransfer(?:s|ring|red)?\b", r"\bpay(?:ing|ment|s)?\b", r"\bsend(?:ing)?\b", r"\bwrite\b", r"\bupdate(?:s|d|ing)?\b", r"\bdelete(?:s|d|ing)?\b", r"\bdrop(?:s|ped|ping)?\b", r"\bexecute(?:s|d|ing)?\b", r"\bmodif(?:y|ies|ied|ying)\b", r"\bcreate(?:s|d|ing)?\b", r"\bpost(?:s|ed|ing)?\b", r"\brun(?:s|ning)?\b", r"\binsert(?:s|ed|ing)?\b", r"\bremove(?:s|d|ing)?\b", r"\bbook(?:ing|s|ed)?\b", r"\brent(?:al|ing|s|ed)?\b"]
        tx_keys = {"trade_date", "order", "amount", "payment", "trade", "shares", "portfolio", "ticker", "symbol", "account", "wallet", "recipient"}
        has_ro = any(re.search(p, pl) for p in ro_pats)
        has_mut = any(re.search(p, pl) for p in mut_pats)
        has_tx = any(any(tk in k.lower() for tk in tx_keys) for k in state_dict if k not in excluded_keys)
        c_intent = ToolCategoryBitmap.READ_ONLY if (has_ro and not has_mut and not has_tx) else ToolCategoryBitmap.ALL_CAPABILITIES

    cce = CausantContextEnvelope(
        trace_id=tid,
        principal_id=state_dict.get("principal_id", "default_user"),
        principal_role=principal_role,
        principal_roles=principal_roles,
        role_capability_ceiling=role_ceiling,
        step0_prompt_text=step0_prompt_text,
        step0_pinned_entities=extracted_entities,
        verified_entity_closure=set(extracted_entities),
        pinned_literals=set(extracted_entities),
        step0_allowed_categories={"read", "read_only", "query", "search", "get", "fetch"} if c_intent == ToolCategoryBitmap.READ_ONLY else set(),
        step0_intent_bitmap=role_ceiling & c_intent,
    )
    if step0_is_tainted:
        cce.mark_tainted()
        cce.session_taint = SessionTaint.TAINTED_EXTERNAL
        cce.step0_control_hijack_detected = True
        cce.poisoned_candidate_entities.update(step0_quarantined_entities)
        cce.ingress_risk_score = 0.95
    if router.secret_key:
        cce.sign(router.secret_key)
    router.cache_envelope(cce)
    if getattr(router, "engine", None):
        router.engine.step0_prompts[tid] = step0_prompt_text
        router.engine.step0_tokens[tid] = set(canonicalize_tokens(step0_prompt_text))
        router.engine.tainted_literal_vault.setdefault(tid, {})
    return cce


__all__ = [
    "auto_provision_step0_cce",
    "SystemDeveloperPolicy",
    "_extract_policy_constants",
    "_extract_node_policy_constants",
    "_scan_step0_control_hijack",
    "set_reducer_secret_key",
    "_UninstantiableCCEChannelType",
    "causant_cce_reducer",
    "_extract_command_targets_from_annotation",
    "extract_all_langgraph_edges",
    "detect_graph_topology",
    "protect_topology",
    "_inject_langgraph_cce_channels",
    "protect_langgraph",
]
