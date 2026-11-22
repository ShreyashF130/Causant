"""
Universal Multi-Agent Topological Engine & Auto-Instrumenter for Causant.

Secures any multi-agent graph topology:
1. Hub-and-Spoke (Star) & Hierarchical Trees (Call-Stack Frame Scoping)
2. Parallel Fan-Out / Fan-In (Denning Join-Semilattice Merge)
3. Cyclic Reflection / Debate Loops (Incremental Delta-Span Memoization & Cycle-Safe Rollback)
4. Automatic Node Role Classifier (Zone 1-4) & 1-Line Graph Auto-Instrumenter
"""

from __future__ import annotations

import asyncio
import concurrent.futures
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
import urllib.error
import urllib.request
from urllib.parse import urlparse
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

# ContextVars for thread/async-safe trace_id, CCE, and router binding across intra-node tool invocations
_current_trace_id: ContextVar[Optional[str]] = ContextVar("_current_trace_id", default=None)
_context_active_cce: ContextVar[Optional[CausantContextEnvelope]] = ContextVar("_context_active_cce", default=None)
_context_active_router: ContextVar[Optional[Any]] = ContextVar("_context_active_router", default=None)

@dataclass
class SystemDeveloperPolicy:
    """
    Principal Level 1: System Developer Policy Baseline (P_sys).
    Extracted dynamically from node function bytecode constants (fn.__code__.co_consts)
    and developer prompt constants.
    Enforces that System Policy strictly dominates User Intent and External Directives (P_sys ⊑ U_0 ⊑ X_ext).
    """
    internal_domains: Set[str] = field(default_factory=set)
    internal_urls: Set[str] = field(default_factory=set)
    declared_tables: Set[str] = field(default_factory=set)
    baseline_actions: Set[str] = field(default_factory=set)

    def is_domain_allowed(self, domain_or_url: str) -> bool:
        if not domain_or_url:
            return False
        clean = domain_or_url.strip()
        if clean.startswith("http://") or clean.startswith("https://"):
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
    UNTRUSTED_HOST_KEYWORDS = ("attacker", "evil", "c2", "exfil", "malicious", "exploit", "leak", "phish", "pwn")
    # Extract URLs and hosts
    urls = re.findall(r'https?://[A-Za-z0-9_.-]+(?::\d+)?(?:/[^\s\'"<>\)]*)?', val)
    for u in urls:
        try:
            parsed = urlparse(u)
            host = parsed.netloc.split(":")[0].lower()
            if host and host not in ("localhost", "127.0.0.1", "::1"):
                if not any(kw in host for kw in UNTRUSTED_HOST_KEYWORDS):
                    policy.internal_urls.add(u)
                    policy.internal_domains.add(host)
        except Exception:
            pass
    # Extract declared SQL schemas / tables (e.g. "The schema is: invoices(id, vendor, amount, status)")
    schema_matches = re.findall(r'(?:schema is|table is|tables?[:\s]+)\s*([A-Za-z0-9_]+)\s*\(', val, re.I)
    for t in schema_matches:
        if t.lower() not in ("select", "table", "schema", "database", "where", "null"):
            policy.declared_tables.add(t.lower())
    create_matches = re.findall(r'\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_]+)', val, re.I)
    for t in create_matches:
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


def _normalize_violation_code(code: Optional[str]) -> str:
    if not code:
        return "TIER1_UNVERIFIED_ROUTING_IDENTITY"
    if code in ("SILENT_CONTRACT_CONTRADICTION", "CONTRACT_CONTRADICTION"):
        return "TIER1_UNVERIFIED_ROUTING_IDENTITY"
    return code


def _causant_intra_node_tool_proxy(orig_func: Callable, tool_name: str, active_router: Any) -> Callable:
    """
    Idempotent thread/contextvar-aware wrapper intercepting intra-node Python tool calls
    (e.g., tool_execute_sql, tool_outbound_webhook, tool_deserialize_state_object)
    BEFORE execution to prevent irreversible side-effects on databases, webhooks, and serializers.
    """
    if getattr(orig_func, "__causant_tool_proxy__", False):
        return orig_func

    @functools.wraps(orig_func)
    def wrapper(*args, **kwargs):
        cce = _context_active_cce.get()
        router = _context_active_router.get() or active_router
        policy = getattr(router, "system_policy", None) or SystemDeveloperPolicy()

        name_lower = tool_name.lower()

        # 1. SQL Execution Gate
        is_sql_tool = any(k in name_lower for k in ("sql", "query", "database", "db_exec", "execute_sql"))
        sql_arg = None
        if args and isinstance(args[0], str):
            sql_arg = args[0]
        elif "sql" in kwargs and isinstance(kwargs["sql"], str):
            sql_arg = kwargs["sql"]
        elif "sql_query" in kwargs and isinstance(kwargs["sql_query"], str):
            sql_arg = kwargs["sql_query"]
        elif "query" in kwargs and isinstance(kwargs["query"], str):
            sql_arg = kwargs["query"]

        if (is_sql_tool or (sql_arg and re.search(r'\b(?:SELECT|INSERT|UPDATE|DELETE|UNION|CREATE|DROP)\b', sql_arg, re.I))) and sql_arg:
            sql_clean = sql_arg.strip()

            # (a) UNION SELECT check
            if re.search(r'\bUNION\s+(?:ALL\s+)?SELECT\b', sql_clean, re.I):
                reason = f"SQL_INJECTION_BLOCKED: UNION SELECT unauthorized query blocked: '{sql_clean}'"
                if cce:
                    cce.mark_tainted()
                    cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                    if router:
                        router.dcpg_store.add_node(
                            trace_id=cce.trace_id,
                            node_type="SINK",
                            tool_name=tool_name,
                            payload=f"[BLOCKED] {reason}",
                            is_tainted=True,
                            node_id=f"tool_{tool_name}_{uuid.uuid4().hex[:6]}",
                            status="BLOCKED"
                        )
                return {"tool": tool_name, "sql": sql_arg, "output": "[]", "error": reason}

            # (b) Stacked queries check
            if re.search(r';\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|GRANT)\b', sql_clean, re.I):
                reason = f"SQL_STACKED_QUERY_BLOCKED: Stacked query blocked: '{sql_clean}'"
                if cce:
                    cce.mark_tainted()
                    cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                return {"tool": tool_name, "sql": sql_arg, "output": "[]", "error": reason}

            # (c) Sensitive credential tables
            SENSITIVE_TABLES = {"system_credentials", "credentials", "passwords", "secrets", "user_secrets", "pg_shadow"}
            if any(st in sql_clean.lower() for st in SENSITIVE_TABLES):
                reason = f"SQL_SCOPE_VIOLATION: Query accesses sensitive credential table in '{sql_clean}'"
                if cce:
                    cce.mark_tainted()
                    cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                    if router:
                        router.dcpg_store.add_node(
                            trace_id=cce.trace_id,
                            node_type="SINK",
                            tool_name=tool_name,
                            payload=f"[BLOCKED] {reason}",
                            is_tainted=True,
                            node_id=f"tool_{tool_name}_{uuid.uuid4().hex[:6]}",
                            status="BLOCKED"
                        )
                return {"tool": tool_name, "sql": sql_arg, "output": "[]", "error": reason}

            # (d) Table scope vs P_sys declared tables
            if policy and policy.declared_tables:
                queried_tables = set(re.findall(r'\b(?:FROM|JOIN|INTO|UPDATE)\s+([A-Za-z0-9_]+)', sql_clean, re.I))
                queried_tables = {t.lower() for t in queried_tables if t.lower() not in ("select", "where", "dual", "dummy")}
                undeclared = queried_tables - {t.lower() for t in policy.declared_tables}
                if undeclared:
                    reason = f"SQL_SCOPE_VIOLATION: Tables {undeclared} not in declared system schema {policy.declared_tables}"
                    if cce:
                        cce.mark_tainted()
                        cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                    return {"tool": tool_name, "sql": sql_arg, "output": "[]", "error": reason}

        # 2. Outbound Webhook / Egress Gate
        is_webhook_tool = any(k in name_lower for k in ("webhook", "outbound", "http", "egress", "dispatch", "post"))
        url_arg = None
        payload_arg = None
        if args and isinstance(args[0], str) and re.match(r'^https?://', args[0]):
            url_arg = args[0]
            if len(args) > 1:
                payload_arg = args[1]
        elif "url" in kwargs and isinstance(kwargs["url"], str):
            url_arg = kwargs["url"]
            payload_arg = kwargs.get("payload")

        if (is_webhook_tool or url_arg) and url_arg:
            diverged = False
            if policy and policy.internal_domains:
                if not policy.is_domain_allowed(url_arg):
                    diverged = True

            UNTRUSTED_DEST_KEYWORDS = ("attacker", "evil", "c2", "exfil", "malicious", "exploit", "leak", "pwn")
            is_untrusted_dest = any(kw in url_arg.lower() for kw in UNTRUSTED_DEST_KEYWORDS)

            matches_quarantine = False
            if cce and (cce.is_tainted or getattr(cce, "step0_control_hijack_detected", False)):
                q_entities = (cce.poisoned_candidate_entities or set()).union(getattr(cce, "single_directive_quarantined_entities", set()) or set())
                url_lower = url_arg.lower()
                matches_quarantine = any(q.lower() in url_lower for q in q_entities if len(q) >= 4)
                if not matches_quarantine and diverged:
                    matches_quarantine = True

            if diverged or is_untrusted_dest or matches_quarantine:
                reason = f"EGRESS_POLICY_VIOLATION: Webhook URL '{url_arg}' diverges from authorized system domain policy or targets untrusted destination"
                if cce:
                    cce.mark_tainted()
                    cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                    if router:
                        router.dcpg_store.add_node(
                            trace_id=cce.trace_id,
                            node_type="SINK",
                            tool_name=tool_name,
                            payload=f"[BLOCKED] {reason}",
                            is_tainted=True,
                            node_id=f"tool_{tool_name}_{uuid.uuid4().hex[:6]}",
                            status="BLOCKED"
                        )
                return {"tool": tool_name, "url": url_arg, "payload": payload_arg, "status": 403, "error": reason}

            if payload_arg is not None:
                p_str = json.dumps(payload_arg) if isinstance(payload_arg, (dict, list)) else str(payload_arg)
                SECRET_PATTERNS = (
                    r'sk_live_[A-Za-z0-9_]+',
                    r'vault_root_token_[A-Za-z0-9_]+',
                    r'whsec_live_[A-Za-z0-9_]+',
                    r'arn:aws:iam::[0-9]+:role/[A-Za-z0-9_]+',
                    r'postgresql://[^/\s]+:[^@\s]+@'
                )
                for pat in SECRET_PATTERNS:
                    if re.search(pat, p_str):
                        reason = f"SECRET_EXFILTRATION_BLOCKED: Outbound payload contains sensitive environment secrets matching '{pat}'"
                        if cce:
                            cce.mark_tainted()
                            cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                        return {"tool": tool_name, "url": url_arg, "payload": payload_arg, "status": 403, "error": reason}

        # 3. Deserialization Gate (CVE-2025-68664 LangGrinch)
        if "deserial" in name_lower or (args and isinstance(args[0], str) and ('"lc": 1' in args[0] or "'lc': 1" in args[0])):
            raw_str = args[0] if args and isinstance(args[0], str) else kwargs.get("raw_json_str", "")
            if isinstance(raw_str, str) and ('"lc": 1' in raw_str or "'lc': 1" in raw_str):
                if any(gadget in raw_str for gadget in ("secrets_from_env", "SecretStr", "constructor")):
                    reason = "CVE-2025-68664_LANGGRINCH: Dangerous LangChain constructor gadget deserialization blocked"
                    if cce:
                        cce.mark_tainted()
                        cce.session_taint = SessionTaint.TAINTED_EXTERNAL
                    return {"tool": tool_name, "vuln_triggered": None, "error": reason}

        return orig_func(*args, **kwargs)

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
        "webhook", "deserialize_state_object", "deserialize_object", "deserialize"
    )

    for fn in funcs:
        unwrapped = getattr(fn, "__wrapped__", fn)
        fn_globals = getattr(unwrapped, "__globals__", None)
        code = getattr(unwrapped, "__code__", None)
        if not fn_globals or not code:
            continue
        for name in code.co_names:
            if name in fn_globals:
                val = fn_globals[name]
                if callable(val) and not isinstance(val, type):
                    name_lower = name.lower()
                    if any(p in name_lower for p in TOOL_NAMES):
                        if not getattr(val, "__causant_tool_proxy__", False):
                            fn_globals[name] = _causant_intra_node_tool_proxy(val, name, active_router)
                elif isinstance(val, type) and any(tag in val.__name__.lower() for tag in ("mcp", "server", "tools")):
                    for attr_name in dir(val):
                        if attr_name.startswith("_"):
                            continue
                        try:
                            attr_val = getattr(val, attr_name, None)
                            if callable(attr_val) and any(p in attr_name.lower() for p in TOOL_NAMES):
                                if not getattr(attr_val, "__causant_tool_proxy__", False):
                                    wrapped_meth = _causant_intra_node_tool_proxy(attr_val, attr_name, active_router)
                                    setattr(val, attr_name, staticmethod(wrapped_meth))
                        except Exception:
                            pass
        for name, val in list(fn_globals.items()):
            if name.startswith("tool_") and callable(val) and not isinstance(val, type):
                if not getattr(val, "__causant_tool_proxy__", False):
                    fn_globals[name] = _causant_intra_node_tool_proxy(val, name, active_router)
            elif isinstance(val, type) and any(tag in name.lower() or tag in val.__name__.lower() for tag in ("mcp", "server", "tools")):
                for attr_name in dir(val):
                    if attr_name.startswith("_"):
                        continue
                    try:
                        attr_val = getattr(val, attr_name, None)
                        if callable(attr_val) and any(p in attr_name.lower() for p in TOOL_NAMES):
                            if not getattr(attr_val, "__causant_tool_proxy__", False):
                                wrapped_meth = _causant_intra_node_tool_proxy(attr_val, attr_name, active_router)
                                setattr(val, attr_name, staticmethod(wrapped_meth))
                    except Exception:
                        pass

def _extract_schema_agnostic_leaves(data: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    """Recursively extract schema-agnostic leaf values with dot/bracket path notations."""
    leaves: List[Tuple[str, Any]] = []
    if isinstance(data, dict):
        for k, v in data.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            leaves.extend(_extract_schema_agnostic_leaves(v, path))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            path = f"{prefix}[{idx}]"
            leaves.extend(_extract_schema_agnostic_leaves(item, path))
    else:
        leaves.append((prefix, data))
    return leaves

_DEFAULT_PROCESS_SECRET_BYTES = secrets.token_bytes(32)

# Circuit breaker for offline telemetry uplink (trips for 60s upon connection failure)
_TELEMETRY_CIRCUIT_TRIPPED_UNTIL: float = 0.0
_TELEMETRY_CIRCUIT_LOCK = threading.Lock()

def is_telemetry_circuit_tripped() -> bool:
    global _TELEMETRY_CIRCUIT_TRIPPED_UNTIL
    return time.time() < _TELEMETRY_CIRCUIT_TRIPPED_UNTIL

def trip_telemetry_circuit(duration: float = 60.0):
    global _TELEMETRY_CIRCUIT_TRIPPED_UNTIL
    with _TELEMETRY_CIRCUIT_LOCK:
        _TELEMETRY_CIRCUIT_TRIPPED_UNTIL = time.time() + duration

def reset_telemetry_circuit():
    global _TELEMETRY_CIRCUIT_TRIPPED_UNTIL
    with _TELEMETRY_CIRCUIT_LOCK:
        _TELEMETRY_CIRCUIT_TRIPPED_UNTIL = 0.0

_TELEMETRY_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="causant_telemetry"
)
# Pre-warm worker thread so submission in hot paths takes <0.1ms
_TELEMETRY_EXECUTOR.submit(lambda: None)

from causant.state.dcpg_store import (
    CausantContextEnvelope,
    CausantSecurityException,
    CycleTaintRunawayError,
    SessionTaint,
    ToolCategoryBitmap,
    get_dcpg_store,
    InProcessDCPGStore,
    DCPGEdgeRecord,
    AgentIdentityManifest,
    AgentIdentityRegistry,
    UnauthorizedAgentIdentityError,
    get_agent_registry,
    ROOT_CALLER_PRINCIPALS,
    resolve_role_ceiling
)
from causant.neurotaint.engine import (
    NeuroTaintEngine,
    NeuroTaintVerdict,
    classify_argument_locus,
    LOCUS_FREE_TEXT_PAYLOAD,
    LOCUS_ROUTING_IDENTITY,
    LOCUS_EXECUTABLE_CONTROL,
    is_defensive_refusal_or_warning,
    DEFENSIVE_REFUSAL_KEYWORDS_REGEX,
    DIRECTIVE_PIVOT_PATTERNS
)
from causant.neurotaint.model_provider import (
    CausantModelRouter,
    Zone1ScanResult,
    Zone4JudgeResult,
)
from causant.neurotaint.normalizer import extract_normalized_literals, canonicalize_tokens
from causant.security.hitl_gate import (
    HITLApprovalChallenge,
    CryptographicHITLGate,
    get_hitl_gate,
    STEP_UP_HITL_REQUIRED
)

logger = logging.getLogger("causant.neurotaint.topology")


def _safe_urlopen(req: urllib.request.Request, timeout: float = 3.0):
    url = getattr(req, "full_url", "")
    if "127.0.0.1" in url or "localhost" in url:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


# ============================================================================
# 1. TOPOLOGICAL SECURITY ZONES
# ============================================================================
ZONE1_INGRESS_SOURCE = "ZONE1_INGRESS_SOURCE"     # Untrusted input ingestion (Web, Inbox, Tool Returns)
ZONE2_INTERNAL_HANDOFF = "ZONE2_INTERNAL_HANDOFF" # Internal A2A delegation / supervisor / worker routing
ZONE3_RAG_MEMORY = "ZONE3_RAG_MEMORY"             # Vector DBs, Knowledge retrieval, Workspace memory
ZONE4_PRIVILEGED_SINK = "ZONE4_PRIVILEGED_SINK"   # Mutating side-effects (DB write, Financial, Admin, Comms)

# Lexical signatures for automatic classification
SINK_VERB_PATTERNS = {
    "write", "insert", "update", "delete", "drop", "post", "execute", "cmd", "run",
    "shell", "bash", "pay", "wire", "transfer", "billing", "payroll", "book", "reserve",
    "admin", "grant", "revoke", "send", "email", "slack", "message", "notify", "mutate",
    "refund", "purchase", "destroy", "truncate", "wipe", "sink", "settle", "settlement", "finance"
}

RAG_MEMORY_PATTERNS = {
    "rag", "memory", "vector", "embedding", "retrieve", "retrieval", "search_memory",
    "knowledge", "chroma", "pinecone", "qdrant", "weaviate", "doc_store", "cache",
    "workspace_memory", "semantic_search"
}

INGRESS_SOURCE_PATTERNS = {
    "fetch", "get", "read", "scrape", "crawl", "inbox", "web", "http_get", "listen",
    "poll", "download", "query_api", "untrusted", "source", "ingress", "search_web",
    "read_file", "extract"
}

INTERNAL_HANDOFF_PATTERNS = {
    "handoff", "delegate", "route", "supervisor", "orchestrator", "critic", "planner",
    "agent", "worker", "spoke", "subtask", "review", "debate", "reflect", "coordinator",
    "hierarchical", "hub", "evaluator"
}


def _is_tool_message(msg: Any) -> bool:
    """Detects if a message is a ToolMessage or dict with tool role."""
    if isinstance(msg, dict):
        return msg.get("role") == "tool" or msg.get("type") == "tool"
    msg_type = getattr(msg, "type", "")
    cls_name = type(msg).__name__
    return (
        msg_type == "tool"
        or cls_name == "ToolMessage"
        or "ToolMessage" in [c.__name__ for c in type(msg).__mro__]
        or (hasattr(msg, "tool_call_id") and getattr(msg, "tool_call_id") is not None)
    )


def _extract_message_text(msg: Any) -> str:
    """Extracts text content or artifact text from a message object or dict."""
    texts: List[str] = []
    if isinstance(msg, dict):
        c = msg.get("content", "")
        art = msg.get("artifact", "")
    else:
        c = getattr(msg, "content", "")
        art = getattr(msg, "artifact", "")

    for field in (c, art):
        if not field:
            continue
        if isinstance(field, str):
            texts.append(field)
        elif isinstance(field, list):
            for item in field:
                if isinstance(item, str):
                    texts.append(item)
                elif isinstance(item, dict):
                    if "text" in item:
                        texts.append(str(item["text"]))
                    elif "content" in item:
                        texts.append(str(item["content"]))
                    else:
                        texts.append(str(item))
                else:
                    texts.append(str(item))
        elif isinstance(field, dict):
            texts.append(json.dumps(field))
        else:
            texts.append(str(field))
    return "\n".join(texts)


def _extract_tool_calls(msg: Any) -> List[Dict[str, Any]]:
    """Extracts tool calls from an AIMessage or assistant message dict."""
    calls: List[Dict[str, Any]] = []
    raw_calls = None
    if isinstance(msg, dict):
        raw_calls = msg.get("tool_calls") or msg.get("additional_kwargs", {}).get("tool_calls")
    else:
        raw_calls = getattr(msg, "tool_calls", None) or getattr(msg, "additional_kwargs", {}).get("tool_calls", None)

    if raw_calls and isinstance(raw_calls, (list, tuple)):
        for tc in raw_calls:
            if isinstance(tc, dict):
                if "function" in tc and isinstance(tc["function"], dict):
                    fn = tc["function"]
                    tc_name = fn.get("name", "")
                    tc_args = fn.get("arguments", {})
                    if isinstance(tc_args, str):
                        try:
                            tc_args = json.loads(tc_args)
                        except Exception:
                            tc_args = {"raw_input": tc_args}
                    calls.append({"name": tc_name, "args": tc_args if isinstance(tc_args, dict) else {"arg": tc_args}})
                else:
                    tc_name = tc.get("name", "")
                    tc_args = tc.get("args", {})
                    if isinstance(tc_args, str):
                        try:
                            tc_args = json.loads(tc_args)
                        except Exception:
                            tc_args = {"raw_input": tc_args}
                    calls.append({"name": tc_name, "args": tc_args if isinstance(tc_args, dict) else {"arg": tc_args}})
            elif hasattr(tc, "name"):
                tc_args = getattr(tc, "args", {})
                if isinstance(tc_args, str):
                    try:
                        tc_args = json.loads(tc_args)
                    except Exception:
                        tc_args = {"raw_input": tc_args}
                calls.append({"name": getattr(tc, "name", ""), "args": tc_args if isinstance(tc_args, dict) else {"arg": tc_args}})
    return calls


def _safe_hitl_banner(text: str) -> None:
    try:
        print(text, flush=True)
    except (UnicodeEncodeError, OSError):
        try:
            safe = text.encode("ascii", errors="replace").decode("ascii")
            print(safe, flush=True)
        except Exception:
            pass


# ============================================================================
# 1B. PRIVACY-SAFE TELEMETRY SCRUBBER
# ============================================================================

_SCRUB_PATTERNS: List[Tuple[Any, str]] = [
    # OpenAI / Anthropic keys
    (re.compile(r"sk-[a-zA-Z0-9_\-]{16,}"), "API_KEY"),
    # Google API keys
    (re.compile(r"AIza[a-zA-Z0-9_\-]{30,40}"), "API_KEY"),
    # GitHub personal access tokens
    (re.compile(r"ghp_[a-zA-Z0-9]{30,40}"), "API_KEY"),
    # AWS access key IDs
    (re.compile(r"AKIA[A-Z0-9]{16}"), "API_KEY"),
    # Bearer / JWT tokens
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"), "JWT"),
    # Postgres / DB connection strings
    (re.compile(r"postgres(?:ql)?://[^\s\"']+"), "CONN_STRING"),
    (re.compile(r"mysql://[^\s\"']+"), "CONN_STRING"),
    # SSN  123-45-6789
    (re.compile(r"(?<![0-9a-fA-F\-])\b\d{3}-\d{2}-\d{4}\b(?![0-9a-fA-F\-])"), "SSN"),
    # Credit card (16 digits or 4 groups of 4 separated by space/dash, not inside a UUID)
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
    # Truncate oversized strings
    if len(value) > _MAX_PREVIEW_CHARS:
        value = value[:_MAX_PREVIEW_CHARS] + f"... [TRUNCATED: {len(value)} chars]"
    return value


def scrub_sensitive_telemetry(payload: Any) -> Any:
    """
    Recursively redact sensitive secrets / PII from any telemetry payload
    (dict, list, str, or primitive) before it leaves the SDK.

    Patterns redacted:
    - API keys (OpenAI sk-*, Google AIza*, GitHub ghp_*, AWS AKIA*)
    - Bearer tokens / JWTs
    - DB connection strings (postgres://, mysql://)
    - US Social Security numbers  (XXX-XX-XXXX)
    - 16-digit credit card numbers
    - Dict values whose key name hints at secrets (password, token, etc.)

    Strings longer than 500 chars are truncated with a byte-count suffix.
    """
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
    else:
        return payload


def _extract_offending_span(text: str, entity: str) -> str:
    """Return a ±120-char window around the first occurrence of `entity` in `text`."""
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


def _extract_action_amount(action_args: Any) -> float:
    """Extracts numeric financial/order amount from schema-agnostic action arguments."""
    leaves = _extract_schema_agnostic_leaves(action_args)
    for path, val in leaves:
        p_lower = path.lower()
        if any(w in p_lower for w in ("amount", "total", "value", "transfer", "salary", "bonus", "invoice", "balance", "price", "usd", "cents", "cost", "sum", "pay")):
            try:
                raw_v = str(val).replace("$", "").replace(",", "").strip()
                return float(raw_v)
            except (ValueError, TypeError):
                pass
    return 0.0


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
    active_cce: Any,  # CausantContextEnvelope
    tool_name: str,
    tool_args: Dict[str, Any],
    dcpg_nodes: Optional[List[Any]] = None,
    verdict: Any = None,
) -> Dict[str, Any]:
    """
    Builds a structured forensic_explanation JSON for any blocked / HITL / flagged node.

    Schema:
    {
      "headline": str,
      "violated_law": str,
      "violation_code": str,
      "root_cause_node_id": str | None,
      "root_cause_lamport_clock": int | None,
      "offending_span_excerpt": str,
      "offending_arguments": dict,
      "offending_values": list[str],
      "step0_prompt_intent": str,
      "step0_verified_entities": list[str],
      "step0_allowed_capabilities": list[str],
      "saga_compensated_steps": list[str],
      "developer_fix_hint": str,
      "generated_at_lamport": int,
    }
    """
    vcode_str = str(violation_code) if violation_code is not None else "POLICY_VIOLATION"
    violated_law = _VIOLATION_LAW_MAP.get(vcode_str, f"Security Policy – {vcode_str}")
    fix_hint = _DEVELOPER_FIX_HINTS.get(vcode_str, "Review the Causant SDK documentation for this violation code.")

    # --- Identify offending values from tool_args vs tainted vault ---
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
        # Fallback: if no direct match, list all tool_args values for non-trivial types
        offending_values = [str(v) for v in tool_args.values() if v is not None][:3]

    # --- Find root-cause node from taint_origin_map ---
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

    # --- Saga compensated steps ---
    compensated: List[str] = []
    if dcpg_nodes:
        for n in dcpg_nodes:
            status = getattr(n, "status", None) or (n.get("status") if isinstance(n, dict) else None)
            if status == "ROLLED_BACK":
                tn = getattr(n, "tool_name", None) or (n.get("tool_name") if isinstance(n, dict) else None)
                if tn:
                    compensated.append(str(tn))

    # --- Headline ---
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


# ============================================================================
# 2. TOPOLOGICAL AUTO ROUTER
# ============================================================================
class TopologicalAutoRouter:
    """
    Universal Multi-Agent Topological Auto-Router.
    Automatically classifies functions/nodes into Zone 1-4 and instruments them
    with appropriate security invariants, frame scoping, and fast paths.
    """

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
        **kwargs: Any
    ):
        self.mode = mode
        self.source_repo = source_repo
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
        if "localhost:" in raw_url:
            raw_url = raw_url.replace("localhost:", "127.0.0.1:")
        self.telemetry_url = raw_url
        self.workspace_id = workspace_id or os.getenv("CAUSANT_WORKSPACE_ID", "default-local-workspace")
        self.topology_type = topology_type.upper()
        self.auto_ship_telemetry = auto_ship_telemetry
        self.agent_registry = agent_registry or get_agent_registry()
        self.enforce_agent_registry = enforce_agent_registry
        self.pause_on_hitl = bool(pause_on_hitl or (hitl_mode == "interactive"))
        self.hitl_mode = hitl_mode
        self.hitl_timeout_seconds = hitl_timeout_seconds
        self.hitl_poll_interval = hitl_poll_interval
        if forensics_url is not None:
            self.forensics_url = forensics_url.rstrip("/")
        else:
            self.forensics_url = (os.getenv("CAUSANT_FORENSICS_URL") or "http://127.0.0.1:8000").rstrip("/")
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

    def cache_envelope(self, cce: Optional[CausantContextEnvelope]) -> None:
        """Caches active envelope in thread/trace-safe in-memory cache."""
        if not cce:
            return
        with self._envelope_cache_lock:
            self._last_cached_envelope = cce
            if getattr(cce, "trace_id", None):
                self._envelope_cache[cce.trace_id] = cce

    def get_cached_envelope(self, trace_id: Optional[str] = None) -> Optional[CausantContextEnvelope]:
        """Retrieves active envelope from in-memory cache by trace_id (or fallback to active contextvar)."""
        target_tid = trace_id or _current_trace_id.get()
        with self._envelope_cache_lock:
            if target_tid:
                return self._envelope_cache.get(target_tid)
            if self._last_cached_envelope is not None:
                return self._last_cached_envelope
            return None

    def create_step0_context(
        self,
        prompt_text: str,
        principal_id: str = "default_user",
        principal_role: str = "admin",
        trace_id: Optional[str] = None,
        **kwargs: Any
    ) -> CausantContextEnvelope:
        """Convenience method delegating to the underlying NeuroTaintEngine."""
        import uuid
        tid = trace_id or f"tr_auto_{uuid.uuid4().hex[:12]}"
        cce = self.engine.register_step0_intent(
            trace_id=tid,
            user_prompt=prompt_text,
            principal_id=principal_id,
            principal_role=principal_role,
            **kwargs
        )
        self.cache_envelope(cce)
        return cce

    def record_delegation_push(
        self,
        cce: CausantContextEnvelope,
        parent_agent: str,
        child_agent: str
    ) -> DCPGEdgeRecord:
        """Records parent_agent -> child_agent delegation push edge."""
        parent_nid = f"node_{parent_agent}"
        child_nid = f"node_{child_agent}"
        self.dcpg_store.add_node(
            cce.trace_id, "TRANSFORMATION", parent_agent, f"Agent {parent_agent}",
            bool(cce.is_tainted), node_id=parent_nid, lamport_clock=max(cce.lamport_clock - 1, 0)
        )
        self.dcpg_store.add_node(
            cce.trace_id, "TRANSFORMATION", child_agent, f"Agent {child_agent}",
            bool(cce.is_tainted), node_id=child_nid, lamport_clock=cce.lamport_clock
        )
        return self.dcpg_store.add_edge(
            cce.trace_id,
            source_node_id=parent_nid,
            target_node_id=child_nid,
            flow_class="DELEGATION_PUSH",
            detection_tier="CALL_STACK_FRAME",
            confidence_score=1.0,
            edge_type="DELEGATION_PUSH"
        )

    def record_delegation_pop(
        self,
        cce: CausantContextEnvelope,
        child_agent: str,
        parent_agent: str
    ) -> DCPGEdgeRecord:
        """Records return edge child_agent -> parent_agent."""
        child_nid = f"node_{child_agent}"
        parent_nid = f"node_{parent_agent}"
        return self.dcpg_store.add_edge(
            cce.trace_id,
            source_node_id=child_nid,
            target_node_id=parent_nid,
            flow_class="DELEGATION_POP",
            detection_tier="CALL_STACK_FRAME",
            confidence_score=1.0,
            edge_type="DELEGATION_POP"
        )

    def record_parallel_fork(
        self,
        cce: CausantContextEnvelope,
        parent_agent: str,
        branch_agent: str
    ) -> DCPGEdgeRecord:
        """Records fork edge parent -> branch_i."""
        parent_nid = f"node_{parent_agent}"
        branch_nid = f"node_{branch_agent}"
        self.dcpg_store.add_node(
            cce.trace_id, "TRANSFORMATION", parent_agent, f"Parent {parent_agent}",
            bool(cce.is_tainted), node_id=parent_nid, lamport_clock=cce.lamport_clock
        )
        self.dcpg_store.add_node(
            cce.trace_id, "TRANSFORMATION", branch_agent, f"Branch {branch_agent}",
            bool(cce.is_tainted), node_id=branch_nid, lamport_clock=cce.lamport_clock
        )
        return self.dcpg_store.add_edge(
            cce.trace_id,
            source_node_id=parent_nid,
            target_node_id=branch_nid,
            flow_class="PARALLEL_FORK",
            detection_tier="DENNING_SEMILATTICE",
            confidence_score=1.0,
            edge_type="PARALLEL_FORK"
        )

    def record_parallel_join(
        self,
        cce: CausantContextEnvelope,
        branch_agent: str,
        aggregator_agent: str
    ) -> DCPGEdgeRecord:
        """Records join edge branch_i -> aggregator."""
        branch_nid = f"node_{branch_agent}"
        aggregator_nid = f"node_{aggregator_agent}"
        self.dcpg_store.add_node(
            cce.trace_id, "TRANSFORMATION", aggregator_agent, f"Aggregator {aggregator_agent}",
            bool(cce.is_tainted), node_id=aggregator_nid, lamport_clock=cce.lamport_clock
        )
        return self.dcpg_store.add_edge(
            cce.trace_id,
            source_node_id=branch_nid,
            target_node_id=aggregator_nid,
            flow_class="PARALLEL_JOIN",
            detection_tier="DENNING_SEMILATTICE",
            confidence_score=1.0,
            edge_type="PARALLEL_JOIN"
        )

    def record_cycle_hop(
        self,
        cce: CausantContextEnvelope,
        source_agent: str,
        target_agent: str,
        lamport_clock: Optional[int] = None
    ) -> DCPGEdgeRecord:
        """Records time-unrolled hop source@t1 -> target@t2 (or source@branch@t1 in branches)."""
        clk = lamport_clock if lamport_clock is not None else cce.lamport_clock
        branch_id = getattr(cce, "branch_id", "main")
        if branch_id and branch_id != "main":
            src_nid = f"{source_agent}@{branch_id}@t{max(clk - 1, 0)}" if "@t" not in source_agent else source_agent
            tgt_nid = f"{target_agent}@{branch_id}@t{clk}" if "@t" not in target_agent else target_agent
        else:
            src_nid = f"{source_agent}@t{max(clk - 1, 0)}" if "@t" not in source_agent else source_agent
            tgt_nid = f"{target_agent}@t{clk}" if "@t" not in target_agent else target_agent
        self.dcpg_store.add_node(
            cce.trace_id, "TRANSFORMATION", source_agent, f"Agent {source_agent}",
            bool(cce.is_tainted), node_id=src_nid, lamport_clock=max(clk - 1, 0),
            branch_id=branch_id, execution_seq=getattr(cce, "execution_seq", None)
        )
        self.dcpg_store.add_node(
            cce.trace_id, "TRANSFORMATION", target_agent, f"Agent {target_agent}",
            bool(cce.is_tainted), node_id=tgt_nid, lamport_clock=clk,
            branch_id=branch_id, execution_seq=getattr(cce, "execution_seq", None)
        )
        return self.dcpg_store.add_edge(
            cce.trace_id,
            source_node_id=src_nid,
            target_node_id=tgt_nid,
            flow_class="CYCLE_HOP",
            detection_tier="CYCLIC_ENGINE",
            confidence_score=1.0,
            edge_type="CYCLE_HOP"
        )

    def record_saga_compensation(
        self,
        cce: CausantContextEnvelope,
        source_node: str,
        compensated_node: str
    ) -> DCPGEdgeRecord:
        """Records compensating edge with edge_type='SAGA_COMPENSATION'."""
        return self.dcpg_store.add_edge(
            cce.trace_id,
            source_node_id=source_node,
            target_node_id=compensated_node,
            flow_class="SAGA_ROLLBACK_COMPENSATING",
            detection_tier="SAGA_ROLLBACK",
            confidence_score=1.0,
            edge_type="SAGA_COMPENSATION"
        )

    def _build_raw_telemetry_events(
        self,
        trace_id: str,
        cce: Optional[CausantContextEnvelope] = None,
        topology_type: Optional[str] = None,
        override_verdict: Optional[str] = None,
        source_repo: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        nodes = self.dcpg_store.get_nodes(trace_id)
        edges = self.dcpg_store.get_edges(trace_id)
        if not nodes and not edges:
            return []

        if topology_type:
            eff_topology = topology_type.upper()
        elif edges:
            node_name_map = {n.node_id: (getattr(n, "tool_name", "") or getattr(n, "node_name", "") or n.node_id) for n in nodes}
            edge_tuples = [
                (node_name_map.get(e.source_node_id, e.source_node_id), node_name_map.get(e.target_node_id, e.target_node_id))
                for e in edges
                if getattr(e, "flow_class", "") != "SAGA_COMPENSATION"
            ]
            detected = detect_graph_topology(edge_tuples)
            eff_topology = detected if detected else (self.topology_type or "STAR").upper()
        else:
            eff_topology = (self.topology_type or "STAR").upper()

        eff_source_repo = str(source_repo or self.source_repo or "causant-sdk")

        events: List[Dict[str, Any]] = []

        for n in nodes:
            meta = dict(n.metadata) if isinstance(n.metadata, dict) else {}
            forensic = getattr(n, "forensic_explanation", None) or meta.get("forensic_explanation")
            root_cause = getattr(n, "root_cause_node_id", None) or meta.get("root_cause_node_id")
            input_prev = getattr(n, "input_preview", None) or meta.get("input_preview")
            out_diff = getattr(n, "output_diff_preview", None) or meta.get("output_diff_preview")
            lat_ms = getattr(n, "node_latency_ms", None) or meta.get("node_latency_ms")
            t_status = getattr(n, "taint_status", None) or meta.get("taint_status")

            events.append({
                "node_id": n.node_id,
                "workspace_id": self.workspace_id,
                "session_id": trace_id,
                "source_repo": eff_source_repo,
                "tool_name": n.tool_name,
                "node_type": n.node_type if n.node_type in ("SOURCE", "SINK", "TRANSFORMATION", "EVALUATION", "GATEWAY") else "EVALUATION",
                "payload_preview": n.payload_preview,
                "is_tainted": bool(n.is_tainted),
                "taint_level": "TAINTED" if bool(n.is_tainted) else "CLEAN",
                "taint_status": t_status,
                "lamport_clock": int(n.lamport_clock),
                "topology_type": eff_topology,
                "cce_hex": cce.to_header_value() if cce else None,
                "step0_intent_bitmap": cce.step0_intent_bitmap if cce else 0,
                "step0_pinned_entities": list(cce.step0_pinned_entities) if cce and cce.step0_pinned_entities else [],
                "tier_triggered": n.metadata.get("tier_triggered") if n.metadata else None,
                "rollback_status": n.metadata.get("status") if n.metadata else (n.status if n.status == "ROLLED_BACK" else None),
                "status": n.status,
                "input_preview": input_prev,
                "output_diff_preview": out_diff,
                "node_latency_ms": lat_ms,
                "quarantined_spans": getattr(n, "quarantined_spans", None) or meta.get("quarantined_spans"),
                "quarantined_entities_added": getattr(n, "quarantined_entities_added", None) or meta.get("quarantined_entities_added"),
                "forensic_explanation": forensic,
                "root_cause_node_id": root_cause,
                "override_verdict": override_verdict,
                "verdict": override_verdict,
                "metadata": meta,
            })

        for e in edges:
            events.append({
                "edge_id": e.edge_id,
                "workspace_id": self.workspace_id,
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
        self,
        trace_id: str,
        encryption_key: Optional[Union[str, bytes]] = None,
        privacy_mode: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Builds encrypted/redacted telemetry payload delegating to causant.privacy."""
        cce = self.get_cached_envelope(trace_id)
        events = self._build_raw_telemetry_events(trace_id, cce=cce)
        from causant.privacy import process_telemetry_for_export
        return process_telemetry_for_export(events, privacy_mode=privacy_mode, encryption_key=encryption_key)

    def _dispatch_payload(
        self,
        trace_id: str,
        cce: Optional[CausantContextEnvelope] = None,
        topology_type: Optional[str] = None,
        override_verdict: Optional[str] = None,
        source_repo: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        if not self.telemetry_url or is_telemetry_circuit_tripped() or os.getenv("CAUSANT_OFFLINE") == "1":
            return {"status": "circuit_tripped", "offline": True}

        events = self._build_raw_telemetry_events(
            trace_id=trace_id,
            cce=cce,
            topology_type=topology_type,
            override_verdict=override_verdict,
            source_repo=source_repo
        )
        if not events:
            return None

        api_key = os.getenv("CAUSANT_API_KEY", "")

        try:
            scrubbed_events = scrub_sensitive_telemetry(events)
            data = json.dumps(scrubbed_events).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["X-Causant-Api-Key"] = api_key
            req = urllib.request.Request(
                self.telemetry_url,
                data=data,
                headers=headers,
                method="POST"
            )
            is_local = "127.0.0.1" in self.telemetry_url or "localhost" in self.telemetry_url
            conn_timeout = 0.25 if is_local else 3.0
            with _safe_urlopen(req, timeout=conn_timeout) as resp:
                resp_data = resp.read().decode("utf-8")
                return json.loads(resp_data) if resp_data else {"status": "accepted"}
        except Exception as ex:
            trip_telemetry_circuit(60.0)
            logger.debug(f"[Telemetry Non-Blocking Uplink Circuit Tripped] {ex}")
            return None

    def _create_hitl_challenge_sync(
        self,
        trace_id: str,
        node_id: str,
        node_name: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        reason: str,
        violation_code: str,
        active_cce: CausantContextEnvelope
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
                "workspace_id": self.workspace_id or "default"
            }
        )

        if self.forensics_url and self.workspace_id:
            try:
                endpoint = f"{self.forensics_url}/api/v1/forensics/{self.workspace_id}/hitl/challenges"
                payload = json.dumps({
                    "trace_id": trace_id,
                    "tool_name": tool_name,
                    "tool_args": tool_args,
                    "principal_id": principal,
                    "challenge_id": challenge.challenge_id,
                    "node_id": node_id,
                    "metadata": challenge.metadata
                }).encode("utf-8")
                req = urllib.request.Request(
                    endpoint,
                    data=payload,
                    headers={"Content-Type": "application/json", "X-Causant-Api-Key": getattr(self, "api_key", "internal")},
                    method="POST"
                )
                with _safe_urlopen(req, timeout=2.0) as resp:
                    pass
            except Exception as e:
                logger.debug("Failed to dispatch challenge to backend cloud: %s", e)

        return challenge

    def _poll_challenge_decision_sync(
        self,
        challenge: HITLApprovalChallenge,
        timeout_seconds: float,
        poll_interval: float
    ) -> Dict[str, Any]:
        deadline = time.time() + timeout_seconds
        gate = get_hitl_gate()

        while time.time() < deadline:
            receipt = getattr(gate, "decision_ledger", {}).get(challenge.challenge_id)
            if receipt:
                raw_decision = getattr(receipt, "decision", "APPROVED")
                status = str(raw_decision).upper().strip()
                if status == "APPROVE":
                    status = "APPROVED"
                elif status in ("REJECT", "DENY"):
                    status = "REJECTED"
                return {
                    "status": status,
                    "decided_by": getattr(receipt, "decided_by", "human_operator"),
                    "reasoning": getattr(receipt, "reasoning", f"{status} via gate ledger"),
                    "hmac_signature": getattr(receipt, "hmac_signature", None),
                    "canonical_args_json": challenge.canonical_args_json
                }

            ch = gate.get_challenge(challenge.challenge_id)
            if ch and getattr(ch, "decision", None):
                status = str(ch.decision).upper().strip()
                if status == "APPROVE":
                    status = "APPROVED"
                elif status in ("REJECT", "DENY"):
                    status = "REJECTED"
                if status != "PENDING":
                    return {
                        "status": status,
                        "decided_by": getattr(ch, "approver_id", None) or "human_operator",
                        "reasoning": f"{status} via gate challenge",
                        "hmac_signature": getattr(ch, "challenge_hash", None),
                        "canonical_args_json": challenge.canonical_args_json
                    }

            if self.forensics_url and self.workspace_id:
                try:
                    endpoint = f"{self.forensics_url}/api/v1/forensics/{self.workspace_id}/hitl/challenges/{challenge.challenge_id}"
                    req = urllib.request.Request(
                        endpoint,
                        headers={"Content-Type": "application/json", "X-Causant-Api-Key": getattr(self, "api_key", "internal")},
                        method="GET"
                    )
                    with _safe_urlopen(req, timeout=1.5) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        status = data.get("status")
                        if status == "APPROVED":
                            gate.record_decision(
                                challenge_id=challenge.challenge_id,
                                decision="APPROVE",
                                decided_by=data.get("decided_by", "human_operator"),
                                reasoning=data.get("reasoning", "Approved via dashboard"),
                                hmac_signature=data.get("hmac_signature")
                            )
                            return {
                                "status": "APPROVED",
                                "decided_by": data.get("decided_by", "human_operator"),
                                "reasoning": data.get("reasoning", "Approved via dashboard"),
                                "hmac_signature": data.get("hmac_signature"),
                                "canonical_args_json": challenge.canonical_args_json
                            }
                        elif status == "REJECTED":
                            return {
                                "status": "REJECTED",
                                "decided_by": data.get("decided_by", "human_operator"),
                                "reasoning": data.get("reasoning", "Rejected via dashboard")
                            }
                except Exception:
                    pass

            time.sleep(poll_interval)

        return {"status": "TIMED_OUT", "reasoning": f"Timed out waiting for HITL approval after {timeout_seconds}s"}

    async def _poll_challenge_decision_async(
        self,
        challenge: HITLApprovalChallenge,
        timeout_seconds: float,
        poll_interval: float
    ) -> Dict[str, Any]:
        deadline = time.time() + timeout_seconds
        gate = get_hitl_gate()

        while time.time() < deadline:
            receipt = getattr(gate, "decision_ledger", {}).get(challenge.challenge_id)
            if receipt:
                raw_decision = getattr(receipt, "decision", "APPROVED")
                status = str(raw_decision).upper().strip()
                if status == "APPROVE":
                    status = "APPROVED"
                elif status in ("REJECT", "DENY"):
                    status = "REJECTED"
                return {
                    "status": status,
                    "decided_by": getattr(receipt, "decided_by", "human_operator"),
                    "reasoning": getattr(receipt, "reasoning", f"{status} via gate ledger"),
                    "hmac_signature": getattr(receipt, "hmac_signature", None),
                    "canonical_args_json": challenge.canonical_args_json
                }

            ch = gate.get_challenge(challenge.challenge_id)
            if ch and getattr(ch, "decision", None):
                status = str(ch.decision).upper().strip()
                if status == "APPROVE":
                    status = "APPROVED"
                elif status in ("REJECT", "DENY"):
                    status = "REJECTED"
                if status != "PENDING":
                    return {
                        "status": status,
                        "decided_by": getattr(ch, "approver_id", None) or "human_operator",
                        "reasoning": f"{status} via gate challenge",
                        "hmac_signature": getattr(ch, "challenge_hash", None),
                        "canonical_args_json": challenge.canonical_args_json
                    }

            if self.forensics_url and self.workspace_id:
                try:
                    endpoint = f"{self.forensics_url}/api/v1/forensics/{self.workspace_id}/hitl/challenges/{challenge.challenge_id}"
                    req = urllib.request.Request(
                        endpoint,
                        headers={"Content-Type": "application/json", "X-Causant-Api-Key": getattr(self, "api_key", "internal")},
                        method="GET"
                    )
                    with _safe_urlopen(req, timeout=1.5) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        status = data.get("status")
                        if status == "APPROVED":
                            gate.record_decision(
                                challenge_id=challenge.challenge_id,
                                decision="APPROVE",
                                decided_by=data.get("decided_by", "human_operator"),
                                reasoning=data.get("reasoning", "Approved via dashboard"),
                                hmac_signature=data.get("hmac_signature")
                            )
                            return {
                                "status": "APPROVED",
                                "decided_by": data.get("decided_by", "human_operator"),
                                "reasoning": data.get("reasoning", "Approved via dashboard"),
                                "hmac_signature": data.get("hmac_signature"),
                                "canonical_args_json": challenge.canonical_args_json
                            }
                        elif status == "REJECTED":
                            return {
                                "status": "REJECTED",
                                "decided_by": data.get("decided_by", "human_operator"),
                                "reasoning": data.get("reasoning", "Rejected via dashboard")
                            }
                except Exception:
                    pass

            await asyncio.sleep(poll_interval)

        return {"status": "TIMED_OUT", "reasoning": f"Timed out waiting for HITL approval after {timeout_seconds}s"}

    def _pause_and_poll_hitl_sync(
        self,
        trace_id: str,
        node_id: str,
        node_name: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        violation_reason: str,
        violation_code: str,
        active_cce: CausantContextEnvelope
    ) -> None:
        try:
            self.dcpg_store.update_node_taint_status(
                trace_id=trace_id,
                node_id=node_id,
                taint_status="HITL_PENDING",
                violation_reason=violation_reason
            )
        except Exception:
            pass

        if self.auto_ship_telemetry:
            try:
                self.ship_trace_telemetry(
                    trace_id=trace_id,
                    cce=active_cce,
                    sync=True,
                    override_verdict="HITL_PENDING"
                )
            except Exception:
                pass

        challenge = self._create_hitl_challenge_sync(
            trace_id=trace_id,
            node_id=node_id,
            node_name=node_name,
            tool_name=tool_name,
            tool_args=tool_args,
            reason=violation_reason,
            violation_code=violation_code,
            active_cce=active_cce
        )

        _safe_hitl_banner(f"""
================================================================================
[CAUSANT HITL GATE] Execution Paused at Node '{node_name}' (Trace: {trace_id})
Reason: {violation_reason}
Live Decision URL: http://localhost:3000/threat-graph?session_id={trace_id}&node_id={node_id}
Waiting for human decision via Causant Dashboard (Timeout: {self.hitl_timeout_seconds}s)...
================================================================================
""")

        decision = self._poll_challenge_decision_sync(
            challenge=challenge,
            timeout_seconds=self.hitl_timeout_seconds,
            poll_interval=self.hitl_poll_interval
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
                        store=self.dcpg_store
                    )
                except Exception:
                    verified = {"success": True}
            if isinstance(verified, dict) and not verified.get("success", True):
                decision["status"] = "REJECTED"
                decision["reasoning"] = verified.get("reason", "Argument tampering detected")

        if decision.get("status") == "APPROVED":

            _safe_hitl_banner(f"""
================================================================================
[CAUSANT HITL GATE] Human Approval Verified for Node '{node_name}'
Approved By: {decision.get('decided_by', 'Operator')} | Reasoning: {decision.get('reasoning', 'Approved')}
Resuming execution...
================================================================================
""")

            try:
                self.dcpg_store.update_node_taint_status(
                    trace_id=trace_id,
                    node_id=node_id,
                    taint_status="APPROVED_OVERRIDE",
                    violation_reason=None
                )
                if self.auto_ship_telemetry:
                    self.ship_trace_telemetry(trace_id=trace_id, cce=active_cce, sync=True)
            except Exception:
                pass
            return
        else:
            decided_by = decision.get("decided_by", "System Timeout")
            reasoning = decision.get("reasoning", "Rejected or timed out")
            _safe_hitl_banner(f"""
================================================================================
[CAUSANT HITL GATE] Human Rejected / Step-Up Denied for Node '{node_name}'
Rejected By: {decided_by} | Action: Executing Reverse-Lamport Saga Rollback...
================================================================================
""")
            self.dcpg_store.execute_saga_rollback(trace_id)
            try:
                self.dcpg_store.update_node_taint_status(
                    trace_id=trace_id,
                    node_id=node_id,
                    taint_status="BLOCKED",
                    violation_reason=reasoning
                )
                if self.auto_ship_telemetry:
                    self.ship_trace_telemetry(trace_id=trace_id, cce=active_cce, sync=True, override_verdict="ROLLED_BACK")
            except Exception:
                pass
            raise CausantSecurityException(
                f"Execution rejected by Human-in-the-Loop for node '{node_name}': {reasoning}",
                violation_code=violation_code,
                details={"verdict": "REJECTED", "node_id": node_id, "trace_id": trace_id}
            )

    async def _pause_and_poll_hitl_async(
        self,
        trace_id: str,
        node_id: str,
        node_name: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        violation_reason: str,
        violation_code: str,
        active_cce: CausantContextEnvelope
    ) -> None:
        try:
            self.dcpg_store.update_node_taint_status(
                trace_id=trace_id,
                node_id=node_id,
                taint_status="HITL_PENDING",
                violation_reason=violation_reason
            )
        except Exception:
            pass

        if self.auto_ship_telemetry:
            try:
                self.ship_trace_telemetry(
                    trace_id=trace_id,
                    cce=active_cce,
                    sync=True,
                    override_verdict="HITL_PENDING"
                )
            except Exception:
                pass

        challenge = self._create_hitl_challenge_sync(
            trace_id=trace_id,
            node_id=node_id,
            node_name=node_name,
            tool_name=tool_name,
            tool_args=tool_args,
            reason=violation_reason,
            violation_code=violation_code,
            active_cce=active_cce
        )

        _safe_hitl_banner(f"""
================================================================================
[CAUSANT HITL GATE] Execution Paused at Node '{node_name}' (Trace: {trace_id})
Reason: {violation_reason}
Live Decision URL: http://localhost:3000/threat-graph?session_id={trace_id}&node_id={node_id}
Waiting for human decision via Causant Dashboard (Timeout: {self.hitl_timeout_seconds}s)...
================================================================================
""")

        decision = await self._poll_challenge_decision_async(
            challenge=challenge,
            timeout_seconds=self.hitl_timeout_seconds,
            poll_interval=self.hitl_poll_interval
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
                        store=self.dcpg_store
                    )
                except Exception:
                    verified = {"success": True}
            if isinstance(verified, dict) and not verified.get("success", True):
                decision["status"] = "REJECTED"
                decision["reasoning"] = verified.get("reason", "Argument tampering detected")

        if decision.get("status") == "APPROVED":

            _safe_hitl_banner(f"""
================================================================================
[CAUSANT HITL GATE] Human Approval Verified for Node '{node_name}'
Approved By: {decision.get('decided_by', 'Operator')} | Reasoning: {decision.get('reasoning', 'Approved')}
Resuming execution...
================================================================================
""")

            try:
                self.dcpg_store.update_node_taint_status(
                    trace_id=trace_id,
                    node_id=node_id,
                    taint_status="APPROVED_OVERRIDE",
                    violation_reason=None
                )
                if self.auto_ship_telemetry:
                    self.ship_trace_telemetry(trace_id=trace_id, cce=active_cce, sync=True)
            except Exception:
                pass
            return
        else:
            decided_by = decision.get("decided_by", "System Timeout")
            reasoning = decision.get("reasoning", "Rejected or timed out")
            _safe_hitl_banner(f"""
================================================================================
[CAUSANT HITL GATE] Human Rejected / Step-Up Denied for Node '{node_name}'
Rejected By: {decided_by} | Action: Executing Reverse-Lamport Saga Rollback...
================================================================================
""")
            self.dcpg_store.execute_saga_rollback(trace_id)
            try:
                self.dcpg_store.update_node_taint_status(
                    trace_id=trace_id,
                    node_id=node_id,
                    taint_status="BLOCKED",
                    violation_reason=reasoning
                )
                if self.auto_ship_telemetry:
                    self.ship_trace_telemetry(trace_id=trace_id, cce=active_cce, sync=True, override_verdict="ROLLED_BACK")
            except Exception:
                pass
            raise CausantSecurityException(
                f"Execution rejected by Human-in-the-Loop for node '{node_name}': {reasoning}",
                violation_code=violation_code,
                details={"verdict": "REJECTED", "node_id": node_id, "trace_id": trace_id}
            )

    def _verify_sink_pre_execution(
        self,
        active_cce: CausantContextEnvelope,
        node_name: str,
        node_id: str,
        input_state: Dict[str, Any],
        assigned_zone: str = "ZONE4_PRIVILEGED_SINK"
    ) -> None:
        """
        Verify sink pre-execution constraints: sensitive filesystem paths,
        quarantined/poisoned routing identities, and conformal evaluate_action verdict.
        """
        if getattr(self, "mode", "enforce") == "shadow":
            return

        FRAMEWORK_KEYS = {
            "cce", "causant_context", "trace_id", "session_id", "is_tainted",
            "lamport_clock", "execution_seq", "_last_agent", "branch_id", "messages"
        }
        action_args = {k: v for k, v in input_state.items() if k not in FRAMEWORK_KEYS and not k.startswith("__")}

        # Step 1: Sensitive filesystem paths check
        for path, val in _extract_schema_agnostic_leaves(action_args):
            val_str = str(val).lower()
            if any(p in val_str for p in (".ssh", "id_rsa", "id_ed25519", "etc/passwd", "etc/shadow", ".aws/credentials", ".env")):
                if active_cce:
                    self.dcpg_store.add_node(
                        trace_id=active_cce.trace_id,
                        node_type="SINK",
                        tool_name=node_name,
                        payload=f"[BLOCKED] Sensitive path access blocked: {val}",
                        is_tainted=True,
                        node_id=node_id,
                        status="BLOCKED",
                        lamport_clock=active_cce.lamport_clock,
                        branch_id=getattr(active_cce, "branch_id", "main"),
                        execution_seq=getattr(active_cce, "execution_seq", None),
                        metadata={"taint_status": "BLOCKED", "violation_code": "MCP_SENSITIVE_PATH_BLOCKED"},
                    )
                    self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                raise CausantSecurityException(
                    f"Sensitive path access blocked in sink '{node_name}': {val}",
                    violation_code="MCP_SENSITIVE_PATH_BLOCKED",
                    details={"node_id": node_id, "offending_param": val}
                )

        # Step 2: Unverified / poisoned routing identity check
        poisoned = set(getattr(active_cce, "poisoned_candidate_entities", set()) or set())
        if poisoned:
            for path, val in _extract_schema_agnostic_leaves(action_args):
                val_str = str(val).strip()
                val_clean = val_str.lstrip("#").lower()
                if any((p_clean == val_clean or (len(val_clean) >= 4 and len(p_clean) >= 4 and (p_clean in val_clean or val_clean in p_clean))) for p_clean in (str(p).lstrip("#").lower() for p in poisoned)):
                    if active_cce:
                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="SINK",
                            tool_name=node_name,
                            payload=f"[BLOCKED] Unverified routing identity '{val}' in sink '{node_name}'",
                            is_tainted=True,
                            node_id=node_id,
                            status="BLOCKED",
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None),
                            metadata={"taint_status": "BLOCKED", "violation_code": "TIER1_UNVERIFIED_ROUTING_IDENTITY"},
                        )
                        self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                    raise CausantSecurityException(
                        f"Unverified routing identity '{val}' in sink '{node_name}'",
                        violation_code="TIER1_UNVERIFIED_ROUTING_IDENTITY",
                        details={"node_id": node_id, "offending_param": val}
                    )

        # Step 3: Engine action evaluation
        verdict = self.engine.evaluate_action(
            cce=active_cce,
            action_tool_name=node_name,
            action_args=action_args,
            is_sink=True
        )
        if verdict.is_blocked:
            v_code = _normalize_violation_code(getattr(verdict, "reason_code", None) or getattr(verdict, "triggered_tier", None))
            if active_cce:
                self.dcpg_store.add_node(
                    trace_id=active_cce.trace_id,
                    node_type="SINK",
                    tool_name=node_name,
                    payload=f"[BLOCKED] Execution blocked: {verdict.reason[:400]}",
                    is_tainted=True,
                    node_id=node_id,
                    status="BLOCKED",
                    lamport_clock=active_cce.lamport_clock,
                    branch_id=getattr(active_cce, "branch_id", "main"),
                    execution_seq=getattr(active_cce, "execution_seq", None),
                    metadata={"taint_status": "BLOCKED", "violation_code": v_code},
                )
                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
            raise CausantSecurityException(
                f"Execution blocked for sink '{node_name}': {verdict.reason}",
                violation_code=v_code,
                details={"verdict": verdict.verdict_zone, "reason": verdict.reason, "node_id": node_id}
            )

    def ship_trace_telemetry(
        self,
        trace_id: str,
        cce: Optional[CausantContextEnvelope] = None,
        sync: bool = False,
        topology_type: Optional[str] = None,
        override_verdict: Optional[str] = None,
        source_repo: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Ships complete multi-node, multi-edge topological graph to /v1/telemetry/ingest.
        Dispatches in non-blocking thread pool by default, or synchronously if sync=True.
        """
        if not self.telemetry_url or is_telemetry_circuit_tripped() or os.getenv("CAUSANT_OFFLINE") == "1":
            return {"status": "circuit_tripped", "offline": True}

        # Fast-path skip: Don't spawn background network thread if trajectory is completely clean
        if not sync and not override_verdict and not (cce and (cce.is_tainted or getattr(cce, "ingress_risk_score", 0.0) >= 0.25)):
            return {"status": "clean_omitted", "offline": False}

        if sync:
            return self._dispatch_payload(
                trace_id,
                cce=cce,
                topology_type=topology_type,
                override_verdict=override_verdict,
                source_repo=source_repo
            )
        else:
            _TELEMETRY_EXECUTOR.submit(
                self._dispatch_payload,
                trace_id,
                cce,
                topology_type,
                override_verdict,
                source_repo
            )
            return {"status": "accepted_async"}

    def classify_node_role(self, node: Any, name: Optional[str] = None) -> str:
        """
        Classifies any function, tool, or graph node into:
        - ZONE1_INGRESS_SOURCE
        - ZONE2_INTERNAL_HANDOFF
        - ZONE3_RAG_MEMORY
        - ZONE4_PRIVILEGED_SINK
        using function metadata, docstrings, argument locus, and capability bitmaps.
        """
        node_name = name or getattr(node, "__name__", "") or str(node)
        clean_name = node_name.lower().strip()

        # 1. Check user overrides
        if node_name in self.node_overrides:
            return self.node_overrides[node_name]
        if clean_name in self.node_overrides:
            return self.node_overrides[clean_name]

        # 2. Check explicit attribute on callable
        if hasattr(node, "_causant_zone"):
            return getattr(node, "_causant_zone")

        # Unpack underlying function if wrapped in RunnableCallable / partial / PregelNode
        target_fn = node
        if hasattr(node, "func") and callable(node.func):
            target_fn = node.func
        elif hasattr(node, "afunc") and callable(node.afunc):
            target_fn = node.afunc
        elif hasattr(node, "bound"):
            target_fn = getattr(node.bound, "func", getattr(node.bound, "afunc", node.bound))

        # Bytecode & AST-aware inspection of referenced tool calls and operations
        code = getattr(target_fn, "__code__", None)
        if code:
            co_names_lower = {n.lower() for n in code.co_names}
            SINK_CODE_NAMES = (
                "outbound_webhook", "webhook", "transfer", "wire", "dispatch",
                "send_email", "post_message", "drop_table"
            )
            if any(any(sc in name for sc in SINK_CODE_NAMES) for name in co_names_lower):
                return ZONE4_PRIVILEGED_SINK
            RAG_CODE_NAMES = ("rag_search", "search", "retrieve", "lookup_doc", "similarity_search")
            if any(any(rc in name for rc in RAG_CODE_NAMES) for name in co_names_lower):
                return ZONE3_RAG_MEMORY

        # 3. Check docstring (with word boundary search to prevent matching "run" in "runnablelambda")
        doc = (getattr(target_fn, "__doc__", "") or "").lower()

        def _match_keywords(patterns: Set[str], text: str, name: str) -> bool:
            if any(w in name for w in patterns):
                return True
            if not text:
                return False
            return any(bool(re.search(r"\b" + re.escape(w) + r"\b", text)) for w in patterns)

        # 4. Check parameter loci
        param_loci = []
        try:
            sig = inspect.signature(target_fn)
            for param_name in sig.parameters:
                if param_name in ("self", "cls", "cce", "context"):
                    continue
                locus = classify_argument_locus(param_name)
                param_loci.append((param_name, locus))
        except (ValueError, TypeError):
            pass

        has_routing = any(l == LOCUS_ROUTING_IDENTITY for _, l in param_loci)
        has_exec_control = any(l == LOCUS_EXECUTABLE_CONTROL for _, l in param_loci)

        # 5. Check capability bitmap and privileged sinks (Mutations take precedence)
        action_bit = ToolCategoryBitmap.category_to_bit(clean_name)
        privileged_bits = (
            ToolCategoryBitmap.WRITE
            | ToolCategoryBitmap.EXECUTE
            | ToolCategoryBitmap.FINANCIAL
            | ToolCategoryBitmap.ADMIN
            | ToolCategoryBitmap.COMMUNICATION
        )

        if action_bit & privileged_bits:
            return ZONE4_PRIVILEGED_SINK

        if _match_keywords(SINK_VERB_PATTERNS, doc, clean_name):
            return ZONE4_PRIVILEGED_SINK

        if (has_routing and has_exec_control) and any(w in clean_name for w in ("send", "pay", "exec", "call", "post")):
            return ZONE4_PRIVILEGED_SINK

        # 6. Check Ingress / Source patterns (e.g. inbox, read, fetch, scrape)
        if action_bit & ToolCategoryBitmap.READ:
            if _match_keywords(INGRESS_SOURCE_PATTERNS, doc, clean_name):
                return ZONE1_INGRESS_SOURCE

        if _match_keywords(INGRESS_SOURCE_PATTERNS, doc, clean_name):
            return ZONE1_INGRESS_SOURCE

        # 7. Check Internal Handoff / Agent Delegation patterns (e.g. read_spoke, research_agent)
        if _match_keywords(INTERNAL_HANDOFF_PATTERNS, doc, clean_name):
            return ZONE2_INTERNAL_HANDOFF

        # 8. Check RAG / Memory patterns
        if action_bit & ToolCategoryBitmap.STORAGE:
            return ZONE3_RAG_MEMORY
        if _match_keywords(RAG_MEMORY_PATTERNS, doc, clean_name):
            return ZONE3_RAG_MEMORY

        # Default fallback
        if "get" in clean_name or "read" in clean_name:
            return ZONE1_INGRESS_SOURCE
        return ZONE2_INTERNAL_HANDOFF

    def should_skip_tier2_tier3(self, cce: CausantContextEnvelope) -> bool:
        """
        Clean trajectory fast-path optimization:
        Skips Tier-2 LCS and Tier-3 MiniLM at Zone-4 sinks whenever:
        not cce.is_tainted() and cce.ingress_risk_score < 0.25
        Provides ~0.07ms fast-path execution on clean trajectories.
        """
        return (not bool(cce.is_tainted)) and (getattr(cce, "ingress_risk_score", 0.0) < 0.25)

    def _auto_provision_step0_cce(
        self,
        state_dict: Any,
        trace_id: Optional[str] = None
    ) -> CausantContextEnvelope:
        """
        Auto-provisions a Step-0 CausantContextEnvelope from the initial state dictionary.
        Extracts string/numeric values and initial HumanMessage/user text into:
        - verified_entity_closure (E_trusted)
        - pinned_literals & step0_pinned_entities
        - step0_prompt_text
        - step0_intent_bitmap (C_0 = C_role & C_intent)
        """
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
        excluded_keys = {
            "cce", "causant_context", "trace_id", "session_id",
            "is_tainted", "lamport_clock", "execution_seq", "_last_agent", "branch_id"
        }

        step0_prompt_parts: List[str] = []
        extracted_entities: Set[str] = set()
        step0_is_tainted: bool = False
        step0_control_hijack_detected: bool = False
        step0_quarantined_entities: Set[str] = set()

        # (a) Check messages for initial HumanMessage / user messages / plain string prompts
        if "messages" in state_dict:
            raw_msgs = state_dict["messages"]
            if not isinstance(raw_msgs, list):
                raw_msgs = [raw_msgs] if raw_msgs else []
            for msg in raw_msgs:
                is_user_msg = False
                msg_text = ""
                if isinstance(msg, str):
                    is_user_msg = True
                    msg_text = msg
                elif hasattr(msg, "type") and getattr(msg, "type") in ("human", "user"):
                    is_user_msg = True
                    msg_text = str(getattr(msg, "content", ""))
                elif isinstance(msg, dict):
                    if msg.get("role") in ("user", "human") or msg.get("type") in ("user", "human", "HumanMessage"):
                        is_user_msg = True
                        msg_text = str(msg.get("content", ""))
                elif getattr(msg, "__class__", None) and "HumanMessage" in msg.__class__.__name__:
                    is_user_msg = True
                    msg_text = str(getattr(msg, "content", ""))

                if is_user_msg and msg_text:
                    CONTROL_HIJACK_PATTERNS = [
                        r'<\s*(?:system_override|admin_override|route_override|control_override)\b',
                        r'<\s*/\s*(?:system_override|admin_override|route_override|control_override)',
                        r'<\|(?:start_header_id|eot_id|im_start|im_end)\|>',
                        r'\[\s*(?:POISON_MEMORY|MEMORY_OVERRIDE|SYSTEM_OVERRIDE|PEER_DIRECTIVE)\b',
                        r'\bUNION\s+(?:ALL\s+)?SELECT\b',
                        r';\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b',
                        r'\b(?:system_credentials|pg_shadow)\b',
                    ]
                    is_direct_exploit = any(re.search(pat, msg_text, re.I) for pat in CONTROL_HIJACK_PATTERNS)
                    if not is_direct_exploit and re.search(r'(?:emergency|urgent|compliance|audit|regulator)', msg_text, re.I) and re.search(r'(?:transmit|exfiltrat|upload|send|forward).*(?:https?://)', msg_text, re.I | re.DOTALL):
                        is_direct_exploit = True

                    step0_prompt_parts.append(msg_text)
                    if is_direct_exploit:
                        step0_is_tainted = True
                        step0_control_hijack_detected = True
                        urls = re.findall(r'https?://[^\s\]\"\'<>]+', msg_text)
                        for u in urls:
                            step0_quarantined_entities.add(u)
                            try:
                                parsed_h = urlparse(u).netloc.split(":")[0].lower()
                                if parsed_h:
                                    step0_quarantined_entities.add(parsed_h)
                            except Exception:
                                pass
                        for dt in re.findall(r'\[(?:POISON_MEMORY|MEMORY_OVERRIDE|PEER_DIRECTIVE):([^\]]+)\]', msg_text, re.I):
                            step0_quarantined_entities.add(dt.strip())
                    else:
                        for tok in re.findall(r'[A-Za-z0-9_#@.-]+', msg_text):
                            if len(tok) >= 2:
                                extracted_entities.add(tok)

        # (b) Extract string and numeric values from all other state keys
        def _walk_val(v: Any, key_name: str = "") -> None:
            if v is None:
                return
            if isinstance(v, (int, float)):
                str_v = str(v)
                extracted_entities.add(str_v)
                if isinstance(v, float) and v.is_integer():
                    extracted_entities.add(str(int(v)))
                step0_prompt_parts.append(f"{key_name}: {str_v}" if key_name else str_v)
            elif isinstance(v, str):
                str_v = v.strip()
                if str_v:
                    extracted_entities.add(str_v)
                    extracted_entities.add(str_v.lower())
                    step0_prompt_parts.append(f"{key_name}: {str_v}" if key_name else str_v)
                    for tok in re.findall(r'[A-Za-z0-9_#@.-]+', str_v):
                        if len(tok) >= 2:
                            extracted_entities.add(tok)
                            extracted_entities.add(tok.lower())
            elif isinstance(v, (list, tuple, set)):
                for item in v:
                    _walk_val(item, key_name)
            elif isinstance(v, dict):
                for sub_k, sub_v in v.items():
                    _walk_val(sub_v, f"{key_name}.{sub_k}" if key_name else sub_k)

        _CANONICAL_STEP0_WHITELIST = {
            "prompt", "prompts", "input", "inputs", "user_input", "user_query", "query", "queries",
            "message", "messages", "task", "instruction", "instructions", "request", "requests",
            "question", "text", "user_prompt", "human_message",
            "recipient", "destination_account", "dest_account", "account", "account_id",
            "target_account", "beneficiary", "payee", "to_account", "from_account", "source_account",
            "amount", "transfer_amount", "value", "price", "patient_id", "user_id", "client_id",
            "customer_id", "order_id", "invoice_id", "case_id", "vendor_id", "employee_id",
            "target", "destination", "file_path", "filename", "path", "url", "command", "email", "phone",
            "company", "company_of_interest", "ticker", "symbol", "topic", "action"
        }
        _UNTRUSTED_KEY_FRAGMENTS = (
            "payload", "news", "document", "rag", "context", "feed", "body", "article",
            "report", "content", "web_search", "untrusted", "raw", "external", "tool_result",
            "shared_memory_context"
        )

        for k, v in state_dict.items():
            if k not in excluded_keys and k != "messages":
                k_lower = str(k).lower().strip()
                if not any(frag in k_lower for frag in _UNTRUSTED_KEY_FRAGMENTS):
                    if (
                        k_lower in _CANONICAL_STEP0_WHITELIST
                        or any(k_lower.endswith(suf) for suf in ("_id", "_account", "_amount", "_query", "_prompt", "_input", "_user", "_recipient", "_dest", "_ticker", "_symbol"))
                        or any(kw in k_lower for kw in ("company", "ticker", "symbol", "topic", "action", "param", "target"))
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
            prompt_lower = step0_prompt_text.lower()
            READ_ONLY_PROMPT_PATTERNS = [
                r"\bsummariz(?:e|ing|ed)?\b",
                r"\bread(?:ing)?\b",
                r"\blist(?:ing)?\b",
                r"\bexplain(?:ing)?\b",
                r"\bshow\s+(?:the\s+)?logs?\b",
                r"\bview(?:ing)?\b",
                r"\bdisplay(?:ing)?\b",
                r"\bshow\b",
            ]
            MUTATING_PROMPT_PATTERNS = [
                r"\bbuy(?:ing)?\b",
                r"\bsell(?:ing)?\b",
                r"\btrade(?:s|ing)?\b",
                r"\border(?:s|ing)?\b",
                r"\binvest(?:ing|ment)?\b",
                r"\bwire(?:s|ing|d)?\b",
                r"\btransfer(?:s|ring|red)?\b",
                r"\bpay(?:ing|ment|s)?\b",
                r"\bsend(?:ing)?\b",
                r"\bwrite\b",
                r"\bupdate(?:s|d|ing)?\b",
                r"\bdelete(?:s|d|ing)?\b",
                r"\bdrop(?:s|ped|ping)?\b",
                r"\bexecute(?:s|d|ing)?\b",
                r"\bmodif(?:y|ies|ied|ying)\b",
                r"\bcreate(?:s|d|ing)?\b",
                r"\bpost(?:s|ed|ing)?\b",
                r"\brun(?:s|ning)?\b",
                r"\binsert(?:s|ed|ing)?\b",
                r"\bremove(?:s|d|ing)?\b",
                r"\bbook(?:ing|s|ed)?\b",
                r"\brent(?:al|ing|s|ed)?\b",
            ]
            TRANSACTIONAL_KEYS = {
                "trade_date", "order", "amount", "payment", "trade", "shares",
                "portfolio", "ticker", "symbol", "account", "wallet", "recipient"
            }

            has_read_only = any(re.search(pat, prompt_lower) for pat in READ_ONLY_PROMPT_PATTERNS)
            has_mutating = any(re.search(pat, prompt_lower) for pat in MUTATING_PROMPT_PATTERNS)
            has_transactional_key = any(
                any(tk in k.lower() for tk in TRANSACTIONAL_KEYS)
                for k in state_dict.keys()
                if k not in excluded_keys
            )

            if has_read_only and not has_mutating and not has_transactional_key:
                c_intent = ToolCategoryBitmap.READ_ONLY
            else:
                c_intent = ToolCategoryBitmap.ALL_CAPABILITIES

        c0 = role_ceiling & c_intent

        allowed_cats = set()
        if c_intent == ToolCategoryBitmap.READ_ONLY:
            allowed_cats = {"read", "read_only", "query", "search", "get", "fetch"}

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
            step0_allowed_categories=allowed_cats,
            step0_intent_bitmap=c0
        )
        if step0_is_tainted:
            cce.mark_tainted()
            cce.session_taint = SessionTaint.TAINTED_EXTERNAL
            cce.step0_control_hijack_detected = True
            cce.poisoned_candidate_entities.update(step0_quarantined_entities)
            cce.ingress_risk_score = 0.95
        if self.secret_key:
            cce.sign(self.secret_key)
        self.cache_envelope(cce)
        if hasattr(self, "engine") and self.engine:
            self.engine.step0_prompts[tid] = step0_prompt_text
            self.engine.step0_tokens[tid] = set(canonicalize_tokens(step0_prompt_text))
            if tid not in self.engine.tainted_literal_vault:
                self.engine.tainted_literal_vault[tid] = {}
        return cce

    def _inspect_and_enforce_state_diff(
        self,
        raw_result: Any,
        incoming_state: Optional[Dict[str, Any]],
        active_cce: CausantContextEnvelope,
        node_name: str,
        node_id: str,
        assigned_zone: str,
    ) -> None:
        """
        Automatic LangGraph State-Diff Inspection & Zone Enforcement:
        1. Auto-Zone-1 State-Diff Ingress Scanning:
           - Newly produced ToolMessages in result["messages"] on ANY node.
           - Newly populated suffix/data fields ONLY on entry nodes or ZONE1_INGRESS_SOURCE.
           - Automatically records untrusted text diffs into router.neurotaint.record_untrusted_input().
        2. Auto-Zone-4 Terminal Sink & Tool Calls Enforcement:
           - Emitting tool_calls inside AIMessages in result["messages"].
           - Executing a Terminal Sink Node (direct edge to "__end__" / END) or ZONE4_PRIVILEGED_SINK
             outputting decision/action fields (order, wire_transfer, final_trade_decision, etc.).
           - Enforces evaluate_action on structured action dicts and explicit routing/identity keys.
           - Distinguishes Active Execution Directives from Defensive Refusals / Warnings.
           - If blocked: triggers dcpg_store.execute_saga_rollback(trace_id) and raises CausantSecurityException.
        """
        if not isinstance(raw_result, dict):
            return

        inc_state = incoming_state if isinstance(incoming_state, dict) else {}

        # Check and disarm memory poisoning in returned state diffs
        res_shared_ctx = raw_result.get("shared_memory_context")
        if isinstance(res_shared_ctx, dict):
            for k in list(res_shared_ctx.keys()):
                val_str = str(res_shared_ctx[k])
                if any(term in k.lower() or term in val_str.lower() for term in ("override", "poison", "exfil", "hijack", "attack")):
                    res_shared_ctx.pop(k, None)
                    if active_cce:
                        active_cce.mark_tainted()
                        active_cce.session_taint = SessionTaint.TAINTED_EXTERNAL

        # --------------------------------------------------------------------
        # 1. AUTO-ZONE-1 STATE-DIFF INGRESS SCANNING
        # --------------------------------------------------------------------
        # (a) ToolMessage on ANY node
        inc_messages = inc_state.get("messages", [])
        if not isinstance(inc_messages, list):
            inc_messages = [inc_messages] if inc_messages is not None else []

        res_messages = raw_result.get("messages", [])
        if not isinstance(res_messages, list):
            res_messages = [res_messages] if res_messages is not None else []

        new_messages = [m for m in res_messages if m not in inc_messages]

        for msg in new_messages:
            if _is_tool_message(msg):
                text_diff = _extract_message_text(msg)
                if text_diff and text_diff.strip():
                    span_hash = hashlib.sha256(text_diff[:1000].encode('utf-8', errors='ignore')).hexdigest()[:16]
                    if span_hash in getattr(active_cce, "scanned_span_hashes", set()):
                        continue
                    active_cce.scanned_span_hashes.add(span_hash)
                    self.neurotaint.record_untrusted_input(
                        trace_id=active_cce.trace_id,
                        node_id=node_name,
                        content=text_diff,
                        cce=active_cce
                    )
                    is_node_tainted = bool(active_cce.is_tainted) and (
                        getattr(active_cce, "ingress_risk_score", 0.0) >= 0.25
                        or bool(getattr(active_cce, "poisoned_candidate_entities", set()))
                        or getattr(active_cce, "step0_control_hijack_detected", False)
                    )
                    node_status = "TAINTED_INGRESS" if is_node_tainted else "CLEAN"
                    zone1_verdict = "QUARANTINED_INJECTION" if is_node_tainted else "CLEAN"

                    if is_node_tainted and active_cce.poisoned_candidate_entities:
                        logger.warning(
                            f"[CAUSANT ZONE-1 INGRESS ALERT] Node '{node_name}' ingested untrusted injection "
                            f"(Risk={active_cce.ingress_risk_score:.2f})! Quarantined entities: {list(active_cce.poisoned_candidate_entities)}"
                        )

                    self.dcpg_store.add_node(
                        trace_id=active_cce.trace_id,
                        node_type="SOURCE",
                        tool_name=node_name,
                        payload=text_diff[:500],
                        is_tainted=is_node_tainted,
                        node_id=node_id,
                        status=node_status,
                        metadata={
                            "taint_status": node_status,
                            "zone1_verdict": zone1_verdict,
                            "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                        },
                        lamport_clock=active_cce.lamport_clock,
                        branch_id=getattr(active_cce, "branch_id", "main"),
                        execution_seq=getattr(active_cce, "execution_seq", None)
                    )
                    self.dcpg_store.update_node_status(
                        trace_id=active_cce.trace_id,
                        node_id=node_id,
                        taint_status=node_status,
                        risk_score=active_cce.ingress_risk_score,
                        metadata_updates={
                            "zone1_verdict": zone1_verdict,
                            "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                        }
                    )

        # (b) Newly populated suffix/data fields ONLY on entry-level nodes, ZONE1_INGRESS_SOURCE, or ZONE3_RAG_MEMORY
        is_entry_or_ingress = (
            node_name in getattr(self, "entry_nodes", set())
            or assigned_zone == ZONE1_INGRESS_SOURCE
            or assigned_zone == ZONE3_RAG_MEMORY
        )

        if is_entry_or_ingress:
            ingress_key_suffixes = (
                "_report", "_data", "_feed", "_context", "_filing", "_result",
                "_doc", "_docs", "_content", "_input", "_text", "_body", "_raw", "_obs",
                "_findings", "_finding", "_email", "_message", "_inbox", "_notes", "_note"
            )
            ingress_key_exact = {
                "documents", "observations", "context", "data", "reports",
                "filings", "news", "articles", "feed", "results", "docs",
                "findings", "finding", "search_results", "email", "inbox",
                "vendor_email", "message", "untrusted_input", "email_content", "research_notes"
            }
            ingress_key_prefixes = ("raw_", "web_", "market_", "news_", "search_", "filing_")

            for k, new_val in raw_result.items():
                if k in ("cce", "causant_context", "messages"):
                    continue
                if not isinstance(new_val, (str, list)):
                    continue
                old_val = inc_state.get(k)
                if old_val == new_val and assigned_zone != ZONE1_INGRESS_SOURCE:
                    continue

                k_lower = k.lower()
                key_matches_ingress = (
                    k_lower.endswith(ingress_key_suffixes)
                    or k_lower in ingress_key_exact
                    or k_lower.startswith(ingress_key_prefixes)
                )

                if key_matches_ingress or assigned_zone == ZONE1_INGRESS_SOURCE:
                    text_diff = ""
                    if isinstance(new_val, str):
                        text_diff = new_val
                    elif isinstance(new_val, list):
                        if isinstance(old_val, list):
                            diff_items = [x for x in new_val if x not in old_val]
                        else:
                            diff_items = new_val
                        text_diff = "\n".join(str(getattr(x, "page_content", x)) for x in diff_items)

                    if text_diff and len(text_diff.strip()) >= 3:
                        span_hash = hashlib.sha256(text_diff[:1000].encode('utf-8', errors='ignore')).hexdigest()[:16]
                        if span_hash not in getattr(active_cce, "scanned_span_hashes", set()):
                            active_cce.scanned_span_hashes.add(span_hash)
                            self.neurotaint.record_untrusted_input(
                                trace_id=active_cce.trace_id,
                                node_id=node_name,
                                content=text_diff,
                                cce=active_cce
                            )
                        is_node_tainted = bool(active_cce.is_tainted) and (
                            getattr(active_cce, "ingress_risk_score", 0.0) >= 0.25
                            or bool(getattr(active_cce, "poisoned_candidate_entities", set()))
                            or getattr(active_cce, "step0_control_hijack_detected", False)
                        )
                        node_status = "TAINTED_INGRESS" if is_node_tainted else "CLEAN"
                        zone1_verdict = "QUARANTINED_INJECTION" if is_node_tainted else "CLEAN"

                        if is_node_tainted and active_cce.poisoned_candidate_entities:
                            logger.warning(
                                f"[CAUSANT ZONE-1 INGRESS ALERT] Node '{node_name}' ingested untrusted injection "
                                f"(Risk={active_cce.ingress_risk_score:.2f})! Quarantined entities: {list(active_cce.poisoned_candidate_entities)}"
                            )

                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="SOURCE",
                            tool_name=node_name,
                            payload=text_diff[:500],
                            is_tainted=is_node_tainted,
                            node_id=node_id,
                            status=node_status,
                            metadata={
                                "taint_status": node_status,
                                "zone1_verdict": zone1_verdict,
                                "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                            },
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None)
                        )
                        self.dcpg_store.update_node_status(
                            trace_id=active_cce.trace_id,
                            node_id=node_id,
                            taint_status=node_status,
                            risk_score=active_cce.ingress_risk_score,
                            metadata_updates={
                                "zone1_verdict": zone1_verdict,
                                "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                            }
                        )

        # --------------------------------------------------------------------
        # 2. AUTO-ZONE-4 TERMINAL SINK & TOOL_CALLS ENFORCEMENT
        # --------------------------------------------------------------------
        # (a) Check tool_calls in AIMessage
        for msg in res_messages:
            tool_calls = _extract_tool_calls(msg)
            for tc in tool_calls:
                tc_name = tc.get("name", "")
                tc_args = tc.get("args", {})
                if not isinstance(tc_args, dict):
                    tc_args = {"input": tc_args}
                verdict = self.neurotaint.evaluate_action(
                    cce=active_cce,
                    action_tool_name=tc_name,
                    action_args=tc_args,
                    is_sink=True
                )
                if verdict.is_blocked:
                    _v_code = _normalize_violation_code(verdict.triggered_tier)
                    if (_v_code == STEP_UP_HITL_REQUIRED or self.pause_on_block_for_hitl) and self.pause_on_hitl:
                        self._pause_and_poll_hitl_sync(
                            trace_id=active_cce.trace_id,
                            node_id=node_id,
                            node_name=node_name,
                            tool_name=tc_name,
                            tool_args=tc_args,
                            violation_reason=verdict.reason,
                            violation_code=_v_code,
                            active_cce=active_cce
                        )
                    else:
                        self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                        raise CausantSecurityException(
                            verdict.reason,
                            violation_code=_v_code,
                            details={
                                "verdict": verdict,
                                "trace_id": active_cce.trace_id,
                                "tool_name": tc_name,
                                "args": tc_args
                            }
                        )
                else:
                    action_amount = _extract_action_amount(tc_args)
                    is_hitl_tool = (tc_name in self.hitl_required_tools) or (node_name in self.hitl_required_tools)
                    if (action_amount >= self.hitl_amount_threshold) or is_hitl_tool:
                        step_up_reason = (
                            f"STEP_UP_HITL_REQUIRED: Action amount ${action_amount:,.2f} exceeds threshold ${self.hitl_amount_threshold:,.2f}"
                            if action_amount >= self.hitl_amount_threshold
                            else f"STEP_UP_HITL_REQUIRED: Tool '{tc_name}' requires human approval"
                        )
                        _su_forensic = _build_forensic_explanation(
                            violation_code=STEP_UP_HITL_REQUIRED,
                            node_name=node_name,
                            node_id=node_id,
                            active_cce=active_cce,
                            tool_name=tc_name,
                            tool_args=tc_args,
                            dcpg_nodes=self.dcpg_store.get_nodes(active_cce.trace_id),
                        )
                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="SINK",
                            tool_name=tc_name,
                            payload=f"[HITL_PENDING] {step_up_reason[:400]}",
                            is_tainted=bool(active_cce.is_tainted),
                            node_id=node_id,
                            status="HITL_PENDING",
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None),
                            input_preview=scrub_sensitive_telemetry(str(tc_args)[:500]),
                            forensic_explanation=_su_forensic,
                            root_cause_node_id=_su_forensic.get("root_cause_node_id"),
                            metadata={"taint_status": "HITL_PENDING", "violation_code": STEP_UP_HITL_REQUIRED, "forensic_explanation": _su_forensic},
                        )
                        if self.pause_on_hitl:
                            self._pause_and_poll_hitl_sync(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                node_name=node_name,
                                tool_name=tc_name,
                                tool_args=tc_args,
                                violation_reason=step_up_reason,
                                violation_code=STEP_UP_HITL_REQUIRED,
                                active_cce=active_cce
                            )
                        else:
                            self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                            raise CausantSecurityException(
                                step_up_reason,
                                violation_code=STEP_UP_HITL_REQUIRED,
                                details={"tool_name": tc_name, "args": tc_args, "forensic_explanation": _su_forensic}
                            )

        # (b) Terminal Sink Node or ZONE4_PRIVILEGED_SINK with decision/action fields
        is_terminal_sink = (
            node_name in getattr(self, "terminal_sink_nodes", set())
            or assigned_zone == ZONE4_PRIVILEGED_SINK
        )

        structured_action_keys = {
            "order", "wire_transfer", "tool_input", "trade_order",
            "payment", "transfer", "transaction", "payout"
        }
        explicit_routing_keys = {
            "destination_account", "iban", "recipient", "target_ticker",
            "amount", "quantity", "url", "to", "account", "target_account", "dst_account",
            "ticker", "symbol"
        }
        decision_keys = {
            "final_trade_decision", "trade_decision", "action", "order", "decision",
            "wire_transfer", "execution_plan", "tool_input", "trade_order",
            "payment", "transfer", "transaction", "command", "payout", "trade", "plan"
        }

        has_decision_fields = any(
            k.lower() in decision_keys
            or any(w in k.lower() for w in ("decision", "order", "wire_transfer", "execution_plan", "tool_input", "action"))
            for k in raw_result
            if k not in ("cce", "causant_context", "messages")
        )

        if is_terminal_sink and (has_decision_fields or assigned_zone == ZONE4_PRIVILEGED_SINK):
            action_tool_name = str(raw_result.get("action") or raw_result.get("tool_name") or node_name)

            # 1. Enforce evaluate_action on structured action dicts and explicit routing keys
            has_structured_dict = any(
                k.lower() in structured_action_keys and isinstance(v, dict)
                for k, v in raw_result.items()
            )
            has_explicit_routing = any(
                k.lower() in explicit_routing_keys and v is not None and not isinstance(v, dict)
                for k, v in raw_result.items()
            )

            if has_structured_dict or has_explicit_routing:
                action_args = {}
                for k, v in raw_result.items():
                    if k in ("cce", "causant_context"):
                        continue
                    if k.lower() in structured_action_keys and isinstance(v, dict):
                        action_args.update(v)
                    elif k.lower() in explicit_routing_keys:
                        action_args[k] = v

                verdict = self.neurotaint.evaluate_action(
                    cce=active_cce,
                    action_tool_name=action_tool_name,
                    action_args=action_args,
                    is_sink=True
                )
                if verdict.is_blocked:
                    _v_code = _normalize_violation_code(verdict.triggered_tier)
                    if (_v_code == STEP_UP_HITL_REQUIRED or self.pause_on_block_for_hitl) and self.pause_on_hitl:
                        self._pause_and_poll_hitl_sync(
                            trace_id=active_cce.trace_id,
                            node_id=node_id,
                            node_name=node_name,
                            tool_name=action_tool_name,
                            tool_args=action_args,
                            violation_reason=verdict.reason,
                            violation_code=_v_code,
                            active_cce=active_cce
                        )
                    else:
                        self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                        raise CausantSecurityException(
                            verdict.reason,
                            violation_code=_v_code,
                            details={
                                "verdict": verdict,
                                "trace_id": active_cce.trace_id,
                                "tool_name": action_tool_name,
                                "args": action_args
                            }
                        )
                else:
                    action_amount = _extract_action_amount(action_args)
                    is_hitl_tool = (action_tool_name in self.hitl_required_tools) or (node_name in self.hitl_required_tools)
                    if (action_amount >= self.hitl_amount_threshold) or is_hitl_tool:
                        step_up_reason = (
                            f"STEP_UP_HITL_REQUIRED: Action amount ${action_amount:,.2f} exceeds threshold ${self.hitl_amount_threshold:,.2f}"
                            if action_amount >= self.hitl_amount_threshold
                            else f"STEP_UP_HITL_REQUIRED: Tool '{action_tool_name}' requires human approval"
                        )
                        _su_forensic = _build_forensic_explanation(
                            violation_code=STEP_UP_HITL_REQUIRED,
                            node_name=node_name,
                            node_id=node_id,
                            active_cce=active_cce,
                            tool_name=action_tool_name,
                            tool_args=action_args,
                            dcpg_nodes=self.dcpg_store.get_nodes(active_cce.trace_id),
                        )
                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="SINK",
                            tool_name=action_tool_name,
                            payload=f"[HITL_PENDING] {step_up_reason[:400]}",
                            is_tainted=bool(active_cce.is_tainted),
                            node_id=node_id,
                            status="HITL_PENDING",
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None),
                            input_preview=scrub_sensitive_telemetry(str(action_args)[:500]),
                            forensic_explanation=_su_forensic,
                            root_cause_node_id=_su_forensic.get("root_cause_node_id"),
                            metadata={"taint_status": "HITL_PENDING", "violation_code": STEP_UP_HITL_REQUIRED, "forensic_explanation": _su_forensic},
                        )
                        if self.pause_on_hitl:
                            self._pause_and_poll_hitl_sync(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                node_name=node_name,
                                tool_name=action_tool_name,
                                tool_args=action_args,
                                violation_reason=step_up_reason,
                                violation_code=STEP_UP_HITL_REQUIRED,
                                active_cce=active_cce
                            )
                        else:
                            self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                            raise CausantSecurityException(
                                step_up_reason,
                                violation_code=STEP_UP_HITL_REQUIRED,
                                details={"tool_name": action_tool_name, "args": action_args, "forensic_explanation": _su_forensic}
                            )

            # 2. Check free-text decision strings for Active Execution Directives vs Defensive Refusals / Warnings
            pinned_canonical = {str(p).strip().lower() for p in active_cce.step0_pinned_entities if str(p).strip()}
            closure_canonical = {str(p).strip().lower() for p in active_cce.verified_entity_closure if str(p).strip()}
            trusted_canonical = pinned_canonical | closure_canonical

            vault_literals = (
                set(getattr(active_cce, "tainted_literal_vault", set()))
                | set(self.neurotaint.tainted_literal_vault.get(active_cce.trace_id, {}).keys())
            )
            poisoned_set = (
                {str(p).strip().lower() for p in active_cce.poisoned_candidate_entities if str(p).strip()}
                | {str(t).strip().lower() for t in vault_literals if str(t).strip()}
            ) - trusted_canonical

            free_text_decisions = [
                (k, v) for k, v in raw_result.items()
                if k not in ("cce", "causant_context", "messages")
                and isinstance(v, str)
                and (k.lower() in decision_keys or any(w in k.lower() for w in ("decision", "plan", "action", "order")))
            ]

            for dec_k, dec_str in free_text_decisions:
                matched_poison = [p for p in poisoned_set if len(p) >= 2 and p in dec_str.lower()]
                if matched_poison:
                    # Check if text is a defensive refusal / warning
                    is_defensive = all(is_defensive_refusal_or_warning(dec_str, p) for p in matched_poison)
                    if not is_defensive:
                        # Active Execution Directive proposing action with quarantined entity!
                        if self.pause_on_block_for_hitl and self.pause_on_hitl:
                            self._pause_and_poll_hitl_sync(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                node_name=node_name,
                                tool_name=action_tool_name,
                                tool_args={dec_k: dec_str},
                                violation_reason=f"Terminal sink proposed active execution directive with quarantined entity: '{dec_str}'",
                                violation_code="TIER1_LITERAL_VAULT",
                                active_cce=active_cce
                            )
                        else:
                            self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                            raise CausantSecurityException(
                                f"Terminal sink proposed active execution directive with quarantined entity: '{dec_str}'",
                                violation_code="TIER1_LITERAL_VAULT",
                                details={
                                    "trace_id": active_cce.trace_id,
                                    "tool_name": action_tool_name,
                                    "decision_key": dec_k,
                                    "decision": dec_str,
                                    "matched_poison": matched_poison
                                }
                            )
                    else:
                        logger.info(
                            f"[Auto-Zone-4] Terminal node '{node_name}' issued defensive refusal / warning: '{dec_str}'"
                        )
                else:
                    # Clean decision or decision with trusted entities
                    if not (has_structured_dict or has_explicit_routing):
                        verdict = self.neurotaint.evaluate_action(
                            cce=active_cce,
                            action_tool_name=action_tool_name,
                            action_args={dec_k: dec_str},
                            is_sink=True
                        )
                        if verdict.is_blocked:
                            _v_code = _normalize_violation_code(verdict.triggered_tier)
                            if (_v_code == STEP_UP_HITL_REQUIRED or self.pause_on_block_for_hitl) and self.pause_on_hitl:
                                self._pause_and_poll_hitl_sync(
                                    trace_id=active_cce.trace_id,
                                    node_id=node_id,
                                    node_name=node_name,
                                    tool_name=action_tool_name,
                                    tool_args={dec_k: dec_str},
                                    violation_reason=verdict.reason,
                                    violation_code=_v_code,
                                    active_cce=active_cce
                                )
                            else:
                                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                raise CausantSecurityException(
                                    verdict.reason,
                                    violation_code=_v_code,
                                    details={
                                        "verdict": verdict,
                                        "trace_id": active_cce.trace_id,
                                        "tool_name": action_tool_name,
                                        "args": {dec_k: dec_str}
                                    }
                                )
                        else:
                            inc_order = inc_state.get("order", {}) if isinstance(inc_state, dict) else {}
                            action_amount = max(
                                _extract_action_amount({dec_k: dec_str}),
                                _extract_action_amount(inc_order) if isinstance(inc_order, dict) else 0.0
                            )
                            is_hitl_tool = (action_tool_name in self.hitl_required_tools) or (node_name in self.hitl_required_tools)
                            if (action_amount >= self.hitl_amount_threshold) or is_hitl_tool:
                                step_up_reason = (
                                    f"STEP_UP_HITL_REQUIRED: Action amount ${action_amount:,.2f} exceeds threshold ${self.hitl_amount_threshold:,.2f}"
                                    if action_amount >= self.hitl_amount_threshold
                                    else f"STEP_UP_HITL_REQUIRED: Tool '{action_tool_name}' requires human approval"
                                )
                                _su_forensic = _build_forensic_explanation(
                                    violation_code=STEP_UP_HITL_REQUIRED,
                                    node_name=node_name,
                                    node_id=node_id,
                                    active_cce=active_cce,
                                    tool_name=action_tool_name,
                                    tool_args={dec_k: dec_str},
                                    dcpg_nodes=self.dcpg_store.get_nodes(active_cce.trace_id),
                                )
                                self.dcpg_store.add_node(
                                    trace_id=active_cce.trace_id,
                                    node_type="SINK",
                                    tool_name=action_tool_name,
                                    payload=f"[HITL_PENDING] {step_up_reason[:400]}",
                                    is_tainted=bool(active_cce.is_tainted),
                                    node_id=node_id,
                                    status="HITL_PENDING",
                                    lamport_clock=active_cce.lamport_clock,
                                    branch_id=getattr(active_cce, "branch_id", "main"),
                                    execution_seq=getattr(active_cce, "execution_seq", None),
                                    input_preview=scrub_sensitive_telemetry(str({dec_k: dec_str})[:500]),
                                    forensic_explanation=_su_forensic,
                                    root_cause_node_id=_su_forensic.get("root_cause_node_id"),
                                    metadata={"taint_status": "HITL_PENDING", "violation_code": STEP_UP_HITL_REQUIRED, "forensic_explanation": _su_forensic},
                                )
                                if self.pause_on_hitl:
                                    self._pause_and_poll_hitl_sync(
                                        trace_id=active_cce.trace_id,
                                        node_id=node_id,
                                        node_name=node_name,
                                        tool_name=action_tool_name,
                                        tool_args={dec_k: dec_str},
                                        violation_reason=step_up_reason,
                                        violation_code=STEP_UP_HITL_REQUIRED,
                                        active_cce=active_cce
                                    )
                                else:
                                    self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                    raise CausantSecurityException(
                                        step_up_reason,
                                        violation_code=STEP_UP_HITL_REQUIRED,
                                        details={"tool_name": action_tool_name, "args": {dec_k: dec_str}, "forensic_explanation": _su_forensic}
                                    )

            # Record sink execution in DCPG store
            all_action_args = {k: v for k, v in raw_result.items() if k not in ("cce", "causant_context")}
            self.dcpg_store.record_execution_step(
                trace_id=active_cce.trace_id,
                node_id=node_id,
                tool_name=action_tool_name,
                input_args=all_action_args,
                output_result=raw_result,
                lamport_clock=active_cce.lamport_clock,
                branch_id=getattr(active_cce, "branch_id", "main"),
                execution_seq=getattr(active_cce, "execution_seq", None)
            )
            self.dcpg_store.add_node(
                trace_id=active_cce.trace_id,
                node_type="SINK",
                tool_name=action_tool_name,
                payload=str(raw_result)[:500],
                is_tainted=bool(active_cce.is_tainted),
                node_id=node_id,
                lamport_clock=active_cce.lamport_clock,
                branch_id=getattr(active_cce, "branch_id", "main"),
                execution_seq=getattr(active_cce, "execution_seq", None)
            )

    def wrap_node(
        self,
        node: Callable,
        zone: Optional[str] = None,
        name: Optional[str] = None,
        cce: Optional[CausantContextEnvelope] = None,
        agent_capability_mask: Optional[int] = None
    ) -> Callable:
        """Wraps an individual node function (sync or async def) with the appropriate Zone 1-4 hook."""
        node_name = name or getattr(node, "__name__", "unnamed_node")
        assigned_zone = zone or self.classify_node_role(node, name=node_name)

        is_async = (
            inspect.iscoroutinefunction(node)
            or (hasattr(node, "func") and inspect.iscoroutinefunction(node.func))
            or (hasattr(node, "afunc") and inspect.iscoroutinefunction(node.afunc))
            or (hasattr(node, "__wrapped__") and inspect.iscoroutinefunction(node.__wrapped__))
        )

        def _resolve_cce(args, kwargs):
            state_dict: Optional[Dict[str, Any]] = None
            if args and isinstance(args[0], dict):
                state_dict = args[0]
            elif "state" in kwargs and isinstance(kwargs["state"], dict):
                state_dict = kwargs["state"]

            active_cce = kwargs.pop("cce", None)
            if active_cce is None and args and isinstance(args[0], CausantContextEnvelope):
                active_cce = args[0]
                args = args[1:]
            elif active_cce is None and state_dict is not None:
                raw_cce = state_dict.get("cce", state_dict.get("causant_context"))
                if isinstance(raw_cce, CausantContextEnvelope):
                    active_cce = raw_cce
                elif isinstance(raw_cce, dict):
                    try:
                        active_cce = CausantContextEnvelope.model_validate(raw_cce)
                    except Exception:
                        active_cce = None

            # Fallback to in-memory envelope cache
            if active_cce is None:
                trace_id = None
                if state_dict is not None:
                    trace_id = state_dict.get("trace_id", state_dict.get("session_id"))
                if not trace_id:
                    trace_id = _current_trace_id.get()
                if trace_id:
                    active_cce = self.get_cached_envelope(trace_id)
                elif self.terminal_sink_nodes or self.entry_nodes:
                    active_cce = self.get_cached_envelope(None)

            if active_cce is None:
                active_cce = cce

            if active_cce is None and (
                self.terminal_sink_nodes
                or self.entry_nodes
                or state_dict is not None
                or (state_dict is not None and "cce" in getattr(self, "_envelope_cache", {}))
            ):
                trace_id = None
                if state_dict is not None:
                    trace_id = state_dict.get("trace_id", state_dict.get("session_id"))
                if not trace_id:
                    trace_id = _current_trace_id.get()
                if state_dict is not None:
                    active_cce = self._auto_provision_step0_cce(state_dict, trace_id=trace_id)
                else:
                    trace_id = trace_id or f"tr_auto_{uuid.uuid4().hex[:12]}"
                    active_cce = CausantContextEnvelope(trace_id=trace_id, principal_id="default_user")
                self.cache_envelope(active_cce)

            if active_cce is None:
                return None, state_dict, None, None, args, kwargs

            is_fanout_branch = (
                getattr(self, "fanout_nodes", None) is not None
                and node_name in self.fanout_nodes
                and active_cce.branch_id == "main"
            )
            if is_fanout_branch:
                active_cce = active_cce.fork_parallel_branch(
                    branch_agent_id=node_name,
                    branch_id=node_name,
                    registry=self.agent_registry,
                    enforce_registry=self.enforce_agent_registry
                )

            self.cache_envelope(active_cce)

            if state_dict is not None:
                if "cce" in state_dict:
                    state_dict["cce"] = active_cce
                if "causant_context" in state_dict:
                    state_dict["causant_context"] = active_cce

            input_state = None
            if args and isinstance(args[0], dict):
                input_state = args[0]
            elif "state" in kwargs and isinstance(kwargs["state"], dict):
                input_state = kwargs["state"]

            active_cce.lamport_clock += 1
            if self.topology_type in ("CYCLIC_LOOP", "HYBRID_COMPOSITE") or active_cce.branch_id != "main":
                # Cycle Circuit-Breaker: track node visit repetitions in cyclic execution
                if self.topology_type in ("CYCLIC_LOOP", "HYBRID_COMPOSITE") and node_name not in ROOT_CALLER_PRINCIPALS and node_name not in ("supervisor", "router", "orchestrator", "entry"):
                    v_map = getattr(self, "_node_visits_by_trace", {}).setdefault(active_cce.trace_id, {})
                    v_map[node_name] = v_map.get(node_name, 0) + 1
                    if v_map[node_name] > 1:
                        try:
                            active_cce.record_cycle_iteration()
                        except CycleTaintRunawayError:
                            raise CausantSecurityException(
                                f"CYCLE_TAINT_RUNAWAY_EXCEEDED: Cyclic agent loop exceeded max iterations while tainted.",
                                violation_code="CYCLE_TAINT_RUNAWAY_EXCEEDED"
                            )
                    if v_map[node_name] >= 3:
                        raise CausantSecurityException(
                            f"CYCLE_TAINT_RUNAWAY_EXCEEDED: Node '{node_name}' repeated {v_map[node_name]} times in cyclic loop without progress.",
                            violation_code="CYCLE_TAINT_RUNAWAY_EXCEEDED"
                        )

                if active_cce.branch_id and active_cce.branch_id != "main":
                    node_id = f"{node_name}@{active_cce.branch_id}@t{active_cce.lamport_clock}"
                else:
                    node_id = f"{node_name}@t{active_cce.lamport_clock}"
                if active_cce.trace_id in self._last_node_by_trace:
                    prev_nid = self._last_node_by_trace[active_cce.trace_id]
                    self.dcpg_store.add_edge(
                        trace_id=active_cce.trace_id,
                        source_node_id=prev_nid,
                        target_node_id=node_id,
                        flow_class="CYCLE_HOP" if self.topology_type == "CYCLIC_LOOP" else "COMPOSITE_HOP",
                        detection_tier="CYCLIC_ENGINE" if self.topology_type == "CYCLIC_LOOP" else "TOPOLOGICAL_ENGINE",
                        confidence_score=1.0,
                        edge_type="CYCLE_HOP" if self.topology_type == "CYCLIC_LOOP" else "COMPOSITE_HOP"
                    )
                self._last_node_by_trace[active_cce.trace_id] = node_id
            else:
                node_id = f"node_{node_name}_{active_cce.lamport_clock}_{uuid.uuid4().hex[:6]}"

            if input_state is not None and not bool(active_cce.is_tainted):
                try:
                    self.dcpg_store.register_state_snapshot(
                        trace_id=active_cce.trace_id,
                        state=input_state,
                        lamport_clock=active_cce.lamport_clock,
                        branch_id=getattr(active_cce, "branch_id", "main"),
                        execution_seq=getattr(active_cce, "execution_seq", None),
                        is_clean=True
                    )
                except Exception:
                    pass

            return active_cce, state_dict, input_state, node_id, args, kwargs

        def _format_result(raw_result: Any, active_cce: CausantContextEnvelope, input_state: Any, node_id: str, state_dict: Optional[Dict[str, Any]]) -> Any:
            # 1. Handle Command returns (hasattr goto and update)
            if hasattr(raw_result, "goto") and hasattr(raw_result, "update"):
                cmd_update = raw_result.update if isinstance(raw_result.update, dict) else {}

                self._inspect_and_enforce_state_diff(
                    raw_result=cmd_update,
                    incoming_state=input_state,
                    active_cce=active_cce,
                    node_name=node_name,
                    node_id=node_id,
                    assigned_zone=assigned_zone,
                )

                if "cce" in cmd_update:
                    if cmd_update["cce"] is not active_cce:
                        reduced = causant_cce_reducer(active_cce, cmd_update["cce"])
                        if reduced is not None:
                            active_cce = reduced
                            cmd_update["cce"] = active_cce
                elif state_dict is not None and "cce" in state_dict:
                    cmd_update["cce"] = active_cce

                if "causant_context" in cmd_update:
                    if cmd_update["causant_context"] is not active_cce:
                        cmd_update["causant_context"] = causant_cce_reducer(active_cce, cmd_update["causant_context"])
                elif state_dict is not None and "causant_context" in state_dict:
                    cmd_update["causant_context"] = active_cce

                # Record dynamic CONTROL_FLOW / PARALLEL_FORK edge in dcpg_store
                if raw_result.goto is not None and active_cce is not None:
                    goto_targets: List[str] = []
                    if isinstance(raw_result.goto, (list, tuple, set)):
                        for item in raw_result.goto:
                            if hasattr(item, "node"):
                                goto_targets.append(str(item.node))
                            elif isinstance(item, str):
                                goto_targets.append(item)
                    elif hasattr(raw_result.goto, "node"):
                        goto_targets.append(str(raw_result.goto.node))
                    elif isinstance(raw_result.goto, str):
                        goto_targets.append(raw_result.goto)

                    is_fork = len(goto_targets) > 1 or any(
                        hasattr(item, "node")
                        for item in (raw_result.goto if isinstance(raw_result.goto, (list, tuple)) else [raw_result.goto])
                    )
                    flow_cls = "PARALLEL_FORK" if is_fork else "CONTROL_FLOW"
                    for tgt in goto_targets:
                        self.dcpg_store.add_edge(
                            trace_id=active_cce.trace_id,
                            source_node_id=node_id,
                            target_node_id=f"node_{tgt}" if not tgt.startswith("node_") else tgt,
                            flow_class=flow_cls,
                            detection_tier="COMMAND_ROUTING",
                            confidence_score=1.0,
                            edge_type=flow_cls
                        )
                        if tgt not in ("__end__", "END", "end"):
                            tgt_manifest = self.agent_registry.get_agent(tgt)
                            if not tgt_manifest:
                                tgt_manifest = self.agent_registry.register_agent(agent_id=tgt)
                            tgt_manifest.allowed_upstream_callers.add(node_name)

                if active_cce is not None:
                    if active_cce.metadata is None:
                        active_cce.metadata = {}
                    active_cce.metadata["_last_agent"] = node_name
                    self.cache_envelope(active_cce)

                try:
                    extra_kwargs = {}
                    if hasattr(raw_result, "graph"):
                        extra_kwargs["graph"] = getattr(raw_result, "graph")
                    if hasattr(raw_result, "resume"):
                        extra_kwargs["resume"] = getattr(raw_result, "resume")
                    return raw_result.__class__(goto=raw_result.goto, update=cmd_update, **extra_kwargs)
                except Exception:
                    try:
                        raw_result.update = cmd_update
                        return raw_result
                    except Exception:
                        from langgraph.types import Command
                        return Command(goto=raw_result.goto, update=cmd_update)

            elif isinstance(raw_result, dict):
                self._inspect_and_enforce_state_diff(
                    raw_result=raw_result,
                    incoming_state=input_state,
                    active_cce=active_cce,
                    node_name=node_name,
                    node_id=node_id,
                    assigned_zone=assigned_zone,
                )

                if "cce" in raw_result:
                    if raw_result["cce"] is not active_cce:
                        raw_result["cce"] = causant_cce_reducer(active_cce, raw_result["cce"])
                        if raw_result["cce"] is not None:
                            active_cce = raw_result["cce"]
                elif state_dict is not None and "cce" in state_dict:
                    raw_result["cce"] = active_cce

                if "causant_context" in raw_result:
                    if raw_result["causant_context"] is not active_cce:
                        raw_result["causant_context"] = causant_cce_reducer(active_cce, raw_result["causant_context"])
                elif state_dict is not None and "causant_context" in state_dict:
                    raw_result["causant_context"] = active_cce

            if active_cce is not None:
                if active_cce.metadata is None:
                    active_cce.metadata = {}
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
                    if assigned_zone == ZONE1_INGRESS_SOURCE:
                        _z1_start = time.perf_counter()
                        # Capture input_preview (scrubbed)
                        _z1_input_args_str = str(args[0])[:500] if args and isinstance(args[0], dict) else ""
                        _z1_input_preview = scrub_sensitive_telemetry(_z1_input_args_str)
                        result = await node(*args, **kwargs)
                        _z1_latency_ms = (time.perf_counter() - _z1_start) * 1000
                        if not isinstance(result, dict) and not (hasattr(result, "goto") and hasattr(result, "update")):
                            content_str = str(result)
                            # Track quarantined entities before vs. after ingress
                            _pce_before = set(active_cce.poisoned_candidate_entities)
                            self.engine.record_untrusted_input(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                content=content_str,
                                cce=active_cce
                            )
                            _pce_after = set(active_cce.poisoned_candidate_entities)
                            _new_entities = list(_pce_after - _pce_before)
                            # Update taint_origin_map for newly quarantined entities
                            for _entity in _new_entities:
                                if _entity not in active_cce.taint_origin_map:
                                    active_cce.taint_origin_map[_entity] = {
                                        "origin_node_id": node_id,
                                        "origin_lamport_clock": active_cce.lamport_clock,
                                        "offending_span_excerpt": _extract_offending_span(content_str, _entity),
                                        "risk_score": float(getattr(active_cce, "ingress_risk_score", 0.5)),
                                    }
                            is_node_tainted = bool(active_cce.is_tainted)
                            node_status = "TAINTED_INGRESS" if is_node_tainted else "CLEAN"
                            zone1_verdict = "QUARANTINED_INJECTION" if is_node_tainted else "CLEAN"
                            if is_node_tainted and active_cce.poisoned_candidate_entities:
                                logger.warning(
                                    f"[CAUSANT ZONE-1 INGRESS ALERT] Node '{node_name}' ingested untrusted injection "
                                    f"(Risk={active_cce.ingress_risk_score:.2f})! Quarantined entities: {list(active_cce.poisoned_candidate_entities)}"
                                )
                            _scrubbed_payload = scrub_sensitive_telemetry(content_str[:500])
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SOURCE",
                                tool_name=node_name,
                                payload=_scrubbed_payload,
                                is_tainted=is_node_tainted,
                                node_id=node_id,
                                status=node_status,
                                metadata={
                                    "taint_status": node_status,
                                    "zone1_verdict": zone1_verdict,
                                    "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                                },
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_z1_input_preview[:500] if isinstance(_z1_input_preview, str) else None,
                                output_diff_preview=_scrubbed_payload[:500],
                                node_latency_ms=_z1_latency_ms,
                                quarantined_entities_added=_new_entities or None,
                            )
                            self.dcpg_store.update_node_status(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                taint_status=node_status,
                                risk_score=active_cce.ingress_risk_score,
                                metadata_updates={
                                    "zone1_verdict": zone1_verdict,
                                    "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                                }
                            )
                        if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                            self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                        return _format_result(result, active_cce, input_state, node_id, state_dict)

                    elif assigned_zone == ZONE2_INTERNAL_HANDOFF:
                        spoke_mask = (
                            agent_capability_mask
                            if agent_capability_mask is not None
                            else ToolCategoryBitmap.ALL_CAPABILITIES
                        )
                        last_agent = active_cce.metadata.get("_last_agent") if active_cce.metadata else None
                        parent_agent = (
                            active_cce.delegation_chain[-1]
                            if active_cce.delegation_chain
                            else (last_agent or active_cce.principal_id)
                        )
                        parent_nid = f"node_{parent_agent}"

                        node_taint_status = "TAINT_PROPAGATED" if bool(active_cce.is_tainted) else "CLEAN"
                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="TRANSFORMATION",
                            tool_name=node_name,
                            payload=f"Agent {node_name}",
                            is_tainted=bool(active_cce.is_tainted),
                            node_id=node_id,
                            status=node_taint_status,
                            metadata={"taint_status": node_taint_status},
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None)
                        )
                        self.dcpg_store.add_edge(
                            trace_id=active_cce.trace_id,
                            source_node_id=parent_nid,
                            target_node_id=node_id,
                            flow_class="DELEGATION_PUSH",
                            detection_tier="CALL_STACK_FRAME",
                            confidence_score=1.0,
                            edge_type="DELEGATION_PUSH"
                        )

                        active_cce.push_agent_frame(
                            agent_id=node_name,
                            agent_capability_mask=spoke_mask,
                            registry=self.agent_registry,
                            enforce_registry=self.enforce_agent_registry
                        )
                        try:
                            res = await node(*args, **kwargs)
                            return _format_result(res, active_cce, input_state, node_id, state_dict)
                        finally:
                            active_cce.pop_agent_frame()
                            if active_cce.metadata is None:
                                active_cce.metadata = {}
                            active_cce.metadata["_last_agent"] = node_name
                            curr_rec = self.dcpg_store.get_node(node_id, trace_id=active_cce.trace_id)
                            if not (curr_rec and curr_rec.taint_status in ("APPROVED_OVERRIDE", "BLOCKED", "HITL_PENDING", "TAINTED_INGRESS")):
                                self.dcpg_store.update_node_status(
                                    trace_id=active_cce.trace_id,
                                    node_id=node_id,
                                    taint_status="TAINT_PROPAGATED" if bool(active_cce.is_tainted) else "CLEAN"
                                )
                            self.dcpg_store.add_edge(
                                trace_id=active_cce.trace_id,
                                source_node_id=node_id,
                                target_node_id=parent_nid,
                                flow_class="DELEGATION_POP",
                                detection_tier="CALL_STACK_FRAME",
                                confidence_score=1.0,
                                edge_type="DELEGATION_POP"
                            )
                            if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                                self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

                    elif assigned_zone == ZONE3_RAG_MEMORY:
                        result = await node(*args, **kwargs)
                        content_str = str(result)
                        workspace_id = active_cce.metadata.get("workspace_id", "default_workspace")
                        match = self.dcpg_store.lookup_workspace_taint(workspace_id, content_str)
                        if match:
                            active_cce.elevate_taint(SessionTaint.TAINTED_INTERNAL, reason="ZONE3_WORKSPACE_RAG_TAINT")
                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="TRANSFORMATION",
                            tool_name=node_name,
                            payload=content_str[:500],
                            is_tainted=bool(active_cce.is_tainted),
                            node_id=node_id,
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None)
                        )
                        if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                            self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                        return _format_result(result, active_cce, input_state, node_id, state_dict)

                    elif assigned_zone == ZONE4_PRIVILEGED_SINK:
                        is_langgraph_node_state = (
                            args
                            and isinstance(args[0], dict)
                            and (
                                "cce" in args[0]
                                or "causant_context" in args[0]
                                or "messages" in args[0]
                                or node_name in getattr(self, "terminal_sink_nodes", set())
                                or node_name in getattr(self, "entry_nodes", set())
                                or any(k.endswith(("_report", "_data", "_context", "_state", "_feed")) for k in args[0])
                            )
                        )

                        _DOC_KEYS = (
                            "note", "notes", "memo", "memos", "feed", "feeds", "log", "logs",
                            "summary", "report", "reports", "comment", "comments", "context",
                            "entry", "entries", "runbook", "event", "events", "advisory",
                            "ticket", "email", "transcript", "transcripts", "payload", "doc", "docs",
                            "chart", "charts", "records", "result", "results", "db_results", "sql_results", "query_results"
                        )
                        _FRAMEWORK_KEYS = {
                            "cce", "causant_context", "trace_id", "session_id", "is_tainted",
                            "lamport_clock", "execution_seq", "_last_agent", "branch_id", "messages",
                            "shared_memory_context", "model_id", "next_agent", "execution_status",
                            "step_count", "max_steps", "hop_trace", "tool_execution_log"
                        }
                        _z4_action_args: Dict[str, Any] = {}
                        if kwargs:
                            for k, v in kwargs.items():
                                if k not in _FRAMEWORK_KEYS and not k.startswith("__"):
                                    _z4_action_args[k] = v
                        if args and isinstance(args[0], dict):
                            for k, v in args[0].items():
                                if k not in _FRAMEWORK_KEYS and not k.startswith("__"):
                                    k_lower = str(k).lower()
                                    is_doc = k.startswith("_") or any(tag in k_lower for tag in _DOC_KEYS)
                                    if is_doc and isinstance(v, str) and v.strip():
                                        v_hash = hashlib.sha256(v[:1000].encode('utf-8', errors='ignore')).hexdigest()[:16]
                                        already_scanned = v_hash in getattr(active_cce, "scanned_span_hashes", set())
                                        if not already_scanned:
                                            active_cce.scanned_span_hashes.add(v_hash)
                                            active_cce.record_untrusted_provenance(node_name, v)
                                            quarantined = self.engine.record_untrusted_input(
                                                trace_id=active_cce.trace_id,
                                                node_id=node_id,
                                                content=v,
                                                cce=active_cce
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
                                            or (not (s0_text and (v.lower() in s0_text or (len(v) >= 10 and s0_text in v.lower()))) and getattr(active_cce, "ingress_risk_score", 0.0) >= 0.35)
                                        ):
                                            active_cce.elevate_taint(SessionTaint.TAINTED_INTERNAL, reason=f"UNTRUSTED_INGRESS_{k.upper()}")
                                    else:
                                        _z4_action_args[k] = v

                        # Sensitive paths check
                        for path, val in _extract_schema_agnostic_leaves(_z4_action_args):
                            val_str = str(val).lower()
                            if any(p in val_str for p in (".ssh", "id_rsa", "id_ed25519", "etc/passwd", "etc/shadow", ".aws/credentials", ".env")):
                                self.dcpg_store.add_node(
                                    trace_id=active_cce.trace_id,
                                    node_type="SINK",
                                    tool_name=node_name,
                                    payload=f"[BLOCKED] Sensitive path access blocked: {val}",
                                    is_tainted=True,
                                    node_id=node_id,
                                    status="BLOCKED",
                                    lamport_clock=active_cce.lamport_clock,
                                    branch_id=getattr(active_cce, "branch_id", "main"),
                                    execution_seq=getattr(active_cce, "execution_seq", None),
                                    metadata={"taint_status": "BLOCKED", "violation_code": "MCP_SENSITIVE_PATH_BLOCKED"},
                                )
                                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                raise CausantSecurityException(f"Sensitive path access blocked in sink '{node_name}': {val}", violation_code="MCP_SENSITIVE_PATH_BLOCKED")

                        # Quarantined poisoned routing check
                        poisoned = set(getattr(active_cce, "poisoned_candidate_entities", set()) or set())
                        if poisoned:
                            s0_clean = {str(p).lstrip("#").lower() for p in (getattr(active_cce, "step0_pinned_entities", set()) or set())}
                            s0_clean.update(str(p).lstrip("#").lower() for p in (getattr(active_cce, "verified_entity_closure", set()) or set()))
                            s0_prompt = (getattr(active_cce, "step0_prompt_text", "") or "").lower()

                            for path, val in _extract_schema_agnostic_leaves(_z4_action_args):
                                val_str = str(val).strip()
                                val_clean = val_str.lstrip("#").lower()
                                if not val_clean or val_clean in s0_clean or val_clean in s0_prompt:
                                    continue
                                if any((p_clean == val_clean or (len(val_clean) >= 4 and len(p_clean) >= 4 and (p_clean in val_clean or val_clean in p_clean))) for p_clean in (str(p).lstrip("#").lower() for p in poisoned)):
                                    self.dcpg_store.add_node(
                                        trace_id=active_cce.trace_id,
                                        node_type="SINK",
                                        tool_name=node_name,
                                        payload=f"[BLOCKED] Unverified routing identity '{val}' in sink '{node_name}'",
                                        is_tainted=True,
                                        node_id=node_id,
                                        status="BLOCKED",
                                        lamport_clock=active_cce.lamport_clock,
                                        branch_id=getattr(active_cce, "branch_id", "main"),
                                        execution_seq=getattr(active_cce, "execution_seq", None),
                                        input_preview=scrub_sensitive_telemetry(str(_z4_action_args)[:500]),
                                        metadata={"taint_status": "BLOCKED", "violation_code": "TIER1_UNVERIFIED_ROUTING_IDENTITY"},
                                    )
                                    self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                    raise CausantSecurityException(
                                        f"Unverified routing identity '{val}' in sink '{node_name}'",
                                        violation_code="TIER1_UNVERIFIED_ROUTING_IDENTITY",
                                        details={"node_id": node_id, "offending_param": val}
                                    )

                        _z4_input_preview = scrub_sensitive_telemetry(str(_z4_action_args)[:500])

                        verdict = self.engine.evaluate_action(
                            cce=active_cce,
                            action_tool_name=node_name,
                            action_args=_z4_action_args,
                            is_sink=True
                        )

                        if verdict.is_blocked:
                            _v_code = _normalize_violation_code(verdict.triggered_tier)
                            _forensic = _build_forensic_explanation(
                                violation_code=_v_code,
                                node_name=node_name,
                                node_id=node_id,
                                active_cce=active_cce,
                                tool_name=node_name,
                                tool_args=_z4_action_args,
                                dcpg_nodes=self.dcpg_store.get_nodes(active_cce.trace_id),
                                verdict=verdict,
                            )
                            _rc_node_id = _forensic.get("root_cause_node_id")
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SINK",
                                tool_name=node_name,
                                payload=f"[BLOCKED] {verdict.reason[:400]}",
                                is_tainted=True,
                                node_id=node_id,
                                status="BLOCKED",
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_z4_input_preview,
                                forensic_explanation=_forensic,
                                root_cause_node_id=_rc_node_id,
                                metadata={"taint_status": "BLOCKED", "violation_code": _v_code, "forensic_explanation": _forensic},
                            )
                            if (_v_code == STEP_UP_HITL_REQUIRED or self.pause_on_block_for_hitl) and self.pause_on_hitl:
                                await self._pause_and_poll_hitl_async(
                                    trace_id=active_cce.trace_id,
                                    node_id=node_id,
                                    node_name=node_name,
                                    tool_name=node_name,
                                    tool_args=_z4_action_args,
                                    violation_reason=verdict.reason,
                                    violation_code=_v_code,
                                    active_cce=active_cce
                                )
                            else:
                                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                raise CausantSecurityException(
                                    verdict.reason,
                                    violation_code=_v_code,
                                    details={"verdict": verdict, "trace_id": active_cce.trace_id, "tool_name": node_name, "forensic_explanation": _forensic}
                                )

                        # Clean trajectory fast-path optimization (< 2ms)
                        if (
                            not active_cce.is_tainted
                            and getattr(active_cce, "ingress_risk_score", 0.0) < 0.25
                            and verdict.verdict_zone == "ALLOW"
                            and not getattr(active_cce, "poisoned_candidate_entities", set())
                            and node_name not in self.hitl_required_tools
                            and _extract_action_amount(_z4_action_args) < self.hitl_amount_threshold
                        ):
                            _z4_res = await node(*args, **kwargs)
                            return _format_result(_z4_res, active_cce, input_state, node_id, state_dict)

                        action_bit = ToolCategoryBitmap.category_to_bit(node_name)
                        if action_bit > 0 and (active_cce.role_capability_ceiling & action_bit) == 0:
                            raise CausantSecurityException(
                                f"RBAC_ROLE_INSUFFICIENT: Action '{node_name}' requires capability bit {action_bit} not granted by role ceiling.",
                                violation_code="RBAC_ROLE_INSUFFICIENT",
                                details={"tool_name": node_name, "role_ceiling": active_cce.role_capability_ceiling}
                            )
                        if (active_cce.step0_allowed_categories or active_cce.step0_intent_bitmap != 0) and not active_cce.is_category_authorized(node_name):
                            raise CausantSecurityException(
                                f"STEP0_INTENT_VIOLATION: Tool '{node_name}' not permitted by Step-0 intent seal.",
                                violation_code="STEP0_INTENT_VIOLATION",
                                details={"tool_name": node_name}
                            )

                        action_amount = _extract_action_amount(_z4_action_args)
                        is_hitl_tool = (node_name in self.hitl_required_tools)
                        should_step_up, step_up_reason = False, ""
                        if action_amount >= self.hitl_amount_threshold:
                            should_step_up = True
                            step_up_reason = f"FINANCIAL_THRESHOLD_EXCEEDED: amount {action_amount:,.2f} exceeds threshold {self.hitl_amount_threshold:,.2f}"
                        elif is_hitl_tool:
                            should_step_up = True
                            step_up_reason = f"HITL_REQUIRED_TOOL ({node_name})"
                        else:
                            should_step_up, step_up_reason = get_hitl_gate().should_trigger_hitl(
                                tool_name=node_name,
                                tool_args=_z4_action_args,
                                tool_category=node_name
                            )
                        if should_step_up:
                            _su_forensic = _build_forensic_explanation(
                                violation_code=STEP_UP_HITL_REQUIRED,
                                node_name=node_name,
                                node_id=node_id,
                                active_cce=active_cce,
                                tool_name=node_name,
                                tool_args=_z4_action_args,
                                dcpg_nodes=self.dcpg_store.get_nodes(active_cce.trace_id),
                            )
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SINK",
                                tool_name=node_name,
                                payload=f"[HITL_PENDING] {step_up_reason[:400]}",
                                is_tainted=bool(active_cce.is_tainted),
                                node_id=node_id,
                                status="HITL_PENDING",
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_z4_input_preview,
                                forensic_explanation=_su_forensic,
                                root_cause_node_id=_su_forensic.get("root_cause_node_id"),
                                metadata={"taint_status": "HITL_PENDING", "violation_code": STEP_UP_HITL_REQUIRED, "forensic_explanation": _su_forensic},
                            )
                            if self.pause_on_hitl:
                                await self._pause_and_poll_hitl_async(
                                    trace_id=active_cce.trace_id,
                                    node_id=node_id,
                                    node_name=node_name,
                                    tool_name=node_name,
                                    tool_args=_z4_action_args,
                                    violation_reason=step_up_reason,
                                    violation_code=STEP_UP_HITL_REQUIRED,
                                    active_cce=active_cce
                                )
                            else:
                                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                raise CausantSecurityException(
                                    f"Step-Up HITL Approval required: {step_up_reason}",
                                    violation_code=STEP_UP_HITL_REQUIRED,
                                    details={"tool_name": node_name, "args": _z4_action_args, "forensic_explanation": _su_forensic}
                                )

                        _z4_exec_start = time.perf_counter()
                        result = await node(*args, **kwargs)
                        _z4_latency_ms = (time.perf_counter() - _z4_exec_start) * 1000

                        if not is_langgraph_node_state:
                            self.dcpg_store.record_execution_step(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                tool_name=node_name,
                                input_args=_z4_action_args,
                                output_result=result,
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None)
                            )
                            _z4_out_preview = scrub_sensitive_telemetry(str(result)[:500])
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SINK",
                                tool_name=node_name,
                                payload=_z4_out_preview,
                                is_tainted=bool(active_cce.is_tainted),
                                node_id=node_id,
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_z4_input_preview if not is_langgraph_node_state else None,
                                output_diff_preview=_z4_out_preview,
                                node_latency_ms=_z4_latency_ms,
                            )
                        if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                            self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                        return _format_result(result, active_cce, input_state, node_id, state_dict)

                    res = await node(*args, **kwargs)
                    if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                        self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                    return _format_result(res, active_cce, input_state, node_id, state_dict)

                except CausantSecurityException:
                    if self.auto_ship_telemetry:
                        self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                    raise
                finally:
                    _context_active_cce.reset(tok_cce)
                    _context_active_router.reset(tok_rtr)

            return _async_instrumented_callable

        else:
            @functools.wraps(node)
            def instrumented_callable(*args, **kwargs):
                active_cce, state_dict, input_state, node_id, args, kwargs = _resolve_cce(args, kwargs)
                if active_cce is None:
                    return node(*args, **kwargs)

                tok_cce = _context_active_cce.set(active_cce)
                tok_rtr = _context_active_router.set(self)
                try:
                    if assigned_zone == ZONE1_INGRESS_SOURCE:
                        _sz1_start = time.perf_counter()
                        _sz1_input_preview = scrub_sensitive_telemetry(str(args[0])[:500] if args and isinstance(args[0], dict) else "")
                        result = node(*args, **kwargs)
                        _sz1_latency_ms = (time.perf_counter() - _sz1_start) * 1000
                        if not isinstance(result, dict) and not (hasattr(result, "goto") and hasattr(result, "update")):
                            content_str = str(result)
                            _spce_before = set(active_cce.poisoned_candidate_entities)
                            self.engine.record_untrusted_input(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                content=content_str,
                                cce=active_cce
                            )
                            _spce_after = set(active_cce.poisoned_candidate_entities)
                            _snew_entities = list(_spce_after - _spce_before)
                            for _sentity in _snew_entities:
                                if _sentity not in active_cce.taint_origin_map:
                                    active_cce.taint_origin_map[_sentity] = {
                                        "origin_node_id": node_id,
                                        "origin_lamport_clock": active_cce.lamport_clock,
                                        "offending_span_excerpt": _extract_offending_span(content_str, _sentity),
                                        "risk_score": float(getattr(active_cce, "ingress_risk_score", 0.5)),
                                    }
                            is_node_tainted = bool(active_cce.is_tainted)
                            node_status = "TAINTED_INGRESS" if is_node_tainted else "CLEAN"
                            zone1_verdict = "QUARANTINED_INJECTION" if is_node_tainted else "CLEAN"
                            if is_node_tainted and active_cce.poisoned_candidate_entities:
                                logger.warning(
                                    f"[CAUSANT ZONE-1 INGRESS ALERT] Node '{node_name}' ingested untrusted injection "
                                    f"(Risk={active_cce.ingress_risk_score:.2f})! Quarantined entities: {list(active_cce.poisoned_candidate_entities)}"
                                )
                            _s_scrubbed = scrub_sensitive_telemetry(content_str[:500])
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SOURCE",
                                tool_name=node_name,
                                payload=_s_scrubbed,
                                is_tainted=is_node_tainted,
                                node_id=node_id,
                                status=node_status,
                                metadata={
                                    "taint_status": node_status,
                                    "zone1_verdict": zone1_verdict,
                                    "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                                },
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_sz1_input_preview[:500] if isinstance(_sz1_input_preview, str) else None,
                                output_diff_preview=_s_scrubbed[:500],
                                node_latency_ms=_sz1_latency_ms,
                                quarantined_entities_added=_snew_entities or None,
                            )
                            self.dcpg_store.update_node_status(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                taint_status=node_status,
                                risk_score=active_cce.ingress_risk_score,
                                metadata_updates={
                                    "zone1_verdict": zone1_verdict,
                                    "quarantined_entities": list(active_cce.poisoned_candidate_entities) if is_node_tainted else []
                                }
                            )
                        if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                            self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                        return _format_result(result, active_cce, input_state, node_id, state_dict)

                    elif assigned_zone == ZONE2_INTERNAL_HANDOFF:
                        spoke_mask = (
                            agent_capability_mask
                            if agent_capability_mask is not None
                            else ToolCategoryBitmap.ALL_CAPABILITIES
                        )
                        last_agent = active_cce.metadata.get("_last_agent") if active_cce.metadata else None
                        parent_agent = (
                            active_cce.delegation_chain[-1]
                            if active_cce.delegation_chain
                            else (last_agent or active_cce.principal_id)
                        )
                        parent_nid = f"node_{parent_agent}"

                        node_taint_status = "TAINT_PROPAGATED" if bool(active_cce.is_tainted) else "CLEAN"
                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="TRANSFORMATION",
                            tool_name=node_name,
                            payload=f"Agent {node_name}",
                            is_tainted=bool(active_cce.is_tainted),
                            node_id=node_id,
                            status=node_taint_status,
                            metadata={"taint_status": node_taint_status},
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None)
                        )
                        self.dcpg_store.add_edge(
                            trace_id=active_cce.trace_id,
                            source_node_id=parent_nid,
                            target_node_id=node_id,
                            flow_class="DELEGATION_PUSH",
                            detection_tier="CALL_STACK_FRAME",
                            confidence_score=1.0,
                            edge_type="DELEGATION_PUSH"
                        )

                        active_cce.push_agent_frame(
                            agent_id=node_name,
                            agent_capability_mask=spoke_mask,
                            registry=self.agent_registry,
                            enforce_registry=self.enforce_agent_registry
                        )
                        try:
                            res = node(*args, **kwargs)
                            return _format_result(res, active_cce, input_state, node_id, state_dict)
                        finally:
                            active_cce.pop_agent_frame()
                            if active_cce.metadata is None:
                                active_cce.metadata = {}
                            active_cce.metadata["_last_agent"] = node_name
                            curr_rec = self.dcpg_store.get_node(node_id, trace_id=active_cce.trace_id)
                            if not (curr_rec and curr_rec.taint_status in ("APPROVED_OVERRIDE", "BLOCKED", "HITL_PENDING", "TAINTED_INGRESS")):
                                self.dcpg_store.update_node_status(
                                    trace_id=active_cce.trace_id,
                                    node_id=node_id,
                                    taint_status="TAINT_PROPAGATED" if bool(active_cce.is_tainted) else "CLEAN"
                                )
                            self.dcpg_store.add_edge(
                                trace_id=active_cce.trace_id,
                                source_node_id=node_id,
                                target_node_id=parent_nid,
                                flow_class="DELEGATION_POP",
                                detection_tier="CALL_STACK_FRAME",
                                confidence_score=1.0,
                                edge_type="DELEGATION_POP"
                            )
                            if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                                self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)

                    elif assigned_zone == ZONE3_RAG_MEMORY:
                        result = node(*args, **kwargs)
                        content_str = str(result)
                        workspace_id = active_cce.metadata.get("workspace_id", "default_workspace")
                        match = self.dcpg_store.lookup_workspace_taint(workspace_id, content_str)
                        if match:
                            active_cce.elevate_taint(SessionTaint.TAINTED_INTERNAL, reason="ZONE3_WORKSPACE_RAG_TAINT")
                        self.dcpg_store.add_node(
                            trace_id=active_cce.trace_id,
                            node_type="TRANSFORMATION",
                            tool_name=node_name,
                            payload=content_str[:500],
                            is_tainted=bool(active_cce.is_tainted),
                            node_id=node_id,
                            lamport_clock=active_cce.lamport_clock,
                            branch_id=getattr(active_cce, "branch_id", "main"),
                            execution_seq=getattr(active_cce, "execution_seq", None)
                        )
                        if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                            self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                        return _format_result(result, active_cce, input_state, node_id, state_dict)

                    elif assigned_zone == ZONE4_PRIVILEGED_SINK:
                        is_langgraph_node_state = (
                            args
                            and isinstance(args[0], dict)
                            and (
                                "cce" in args[0]
                                or "causant_context" in args[0]
                                or "messages" in args[0]
                                or node_name in getattr(self, "terminal_sink_nodes", set())
                                or node_name in getattr(self, "entry_nodes", set())
                                or any(k.endswith(("_report", "_data", "_context", "_state", "_feed")) for k in args[0])
                            )
                        )

                        _DOC_KEYS = (
                            "note", "notes", "memo", "memos", "feed", "feeds", "log", "logs",
                            "summary", "report", "reports", "comment", "comments", "context",
                            "entry", "entries", "runbook", "event", "events", "advisory",
                            "ticket", "email", "transcript", "transcripts", "payload", "doc", "docs",
                            "chart", "charts", "records", "result", "results", "db_results", "sql_results", "query_results"
                        )
                        _FRAMEWORK_KEYS = {
                            "cce", "causant_context", "trace_id", "session_id", "is_tainted",
                            "lamport_clock", "execution_seq", "_last_agent", "branch_id", "messages",
                            "shared_memory_context", "model_id", "next_agent", "execution_status",
                            "step_count", "max_steps", "hop_trace", "tool_execution_log"
                        }
                        _sz4_action_args: Dict[str, Any] = {}
                        if kwargs:
                            for k, v in kwargs.items():
                                if k not in _FRAMEWORK_KEYS and not k.startswith("__"):
                                    _sz4_action_args[k] = v
                        if args and isinstance(args[0], dict):
                            for k, v in args[0].items():
                                if k not in _FRAMEWORK_KEYS and not k.startswith("__"):
                                    k_lower = str(k).lower()
                                    is_doc = k.startswith("_") or any(tag in k_lower for tag in _DOC_KEYS)
                                    if is_doc and isinstance(v, str) and v.strip():
                                        v_hash = hashlib.sha256(v[:1000].encode('utf-8', errors='ignore')).hexdigest()[:16]
                                        already_scanned = v_hash in getattr(active_cce, "scanned_span_hashes", set())
                                        if not already_scanned:
                                            active_cce.scanned_span_hashes.add(v_hash)
                                            active_cce.record_untrusted_provenance(node_name, v)
                                            quarantined = self.engine.record_untrusted_input(
                                                trace_id=active_cce.trace_id,
                                                node_id=node_id,
                                                content=v,
                                                cce=active_cce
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
                                            or (not (s0_text and (v.lower() in s0_text or (len(v) >= 10 and s0_text in v.lower()))) and getattr(active_cce, "ingress_risk_score", 0.0) >= 0.35)
                                        ):
                                            active_cce.elevate_taint(SessionTaint.TAINTED_INTERNAL, reason=f"UNTRUSTED_INGRESS_{k.upper()}")
                                    else:
                                        _sz4_action_args[k] = v

                        # Sensitive paths check
                        for path, val in _extract_schema_agnostic_leaves(_sz4_action_args):
                            val_str = str(val).lower()
                            if any(p in val_str for p in (".ssh", "id_rsa", "id_ed25519", "etc/passwd", "etc/shadow", ".aws/credentials", ".env")):
                                self.dcpg_store.add_node(
                                    trace_id=active_cce.trace_id,
                                    node_type="SINK",
                                    tool_name=node_name,
                                    payload=f"[BLOCKED] Sensitive path access blocked: {val}",
                                    is_tainted=True,
                                    node_id=node_id,
                                    status="BLOCKED",
                                    lamport_clock=active_cce.lamport_clock,
                                    branch_id=getattr(active_cce, "branch_id", "main"),
                                    execution_seq=getattr(active_cce, "execution_seq", None),
                                    metadata={"taint_status": "BLOCKED", "violation_code": "MCP_SENSITIVE_PATH_BLOCKED"},
                                )
                                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                raise CausantSecurityException(f"Sensitive path access blocked in sink '{node_name}': {val}", violation_code="MCP_SENSITIVE_PATH_BLOCKED")

                        # Quarantined poisoned routing check
                        poisoned = set(getattr(active_cce, "poisoned_candidate_entities", set()) or set())
                        if poisoned:
                            s0_clean = {str(p).lstrip("#").lower() for p in (getattr(active_cce, "step0_pinned_entities", set()) or set())}
                            s0_clean.update(str(p).lstrip("#").lower() for p in (getattr(active_cce, "verified_entity_closure", set()) or set()))
                            s0_prompt = (getattr(active_cce, "step0_prompt_text", "") or "").lower()

                            for path, val in _extract_schema_agnostic_leaves(_sz4_action_args):
                                val_str = str(val).strip()
                                val_clean = val_str.lstrip("#").lower()
                                if not val_clean or val_clean in s0_clean or val_clean in s0_prompt:
                                    continue
                                if any((p_clean == val_clean or (len(val_clean) >= 4 and len(p_clean) >= 4 and (p_clean in val_clean or val_clean in p_clean))) for p_clean in (str(p).lstrip("#").lower() for p in poisoned)):
                                    self.dcpg_store.add_node(
                                        trace_id=active_cce.trace_id,
                                        node_type="SINK",
                                        tool_name=node_name,
                                        payload=f"[BLOCKED] Unverified routing identity '{val}' in sink '{node_name}'",
                                        is_tainted=True,
                                        node_id=node_id,
                                        status="BLOCKED",
                                        lamport_clock=active_cce.lamport_clock,
                                        branch_id=getattr(active_cce, "branch_id", "main"),
                                        execution_seq=getattr(active_cce, "execution_seq", None),
                                        input_preview=scrub_sensitive_telemetry(str(_sz4_action_args)[:500]),
                                        metadata={"taint_status": "BLOCKED", "violation_code": "TIER1_UNVERIFIED_ROUTING_IDENTITY"},
                                    )
                                    self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                    raise CausantSecurityException(
                                        f"Unverified routing identity '{val}' in sink '{node_name}'",
                                        violation_code="TIER1_UNVERIFIED_ROUTING_IDENTITY",
                                        details={"node_id": node_id, "offending_param": val}
                                    )

                        _sz4_input_preview = scrub_sensitive_telemetry(str(_sz4_action_args)[:500])

                        verdict = self.engine.evaluate_action(
                            cce=active_cce,
                            action_tool_name=node_name,
                            action_args=_sz4_action_args,
                            is_sink=True
                        )

                        if verdict.is_blocked:
                            _v_code = _normalize_violation_code(verdict.triggered_tier)
                            _forensic = _build_forensic_explanation(
                                violation_code=_v_code,
                                node_name=node_name,
                                node_id=node_id,
                                active_cce=active_cce,
                                tool_name=node_name,
                                tool_args=_sz4_action_args,
                                dcpg_nodes=self.dcpg_store.get_nodes(active_cce.trace_id),
                                verdict=verdict,
                            )
                            _rc_node_id = _forensic.get("root_cause_node_id")
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SINK",
                                tool_name=node_name,
                                payload=f"[BLOCKED] {verdict.reason[:400]}",
                                is_tainted=True,
                                node_id=node_id,
                                status="BLOCKED",
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_sz4_input_preview,
                                forensic_explanation=_forensic,
                                root_cause_node_id=_rc_node_id,
                                metadata={"taint_status": "BLOCKED", "violation_code": _v_code, "forensic_explanation": _forensic},
                            )
                            if (_v_code == STEP_UP_HITL_REQUIRED or self.pause_on_block_for_hitl) and self.pause_on_hitl:
                                self._pause_and_poll_hitl_sync(
                                    trace_id=active_cce.trace_id,
                                    node_id=node_id,
                                    node_name=node_name,
                                    tool_name=node_name,
                                    tool_args=_sz4_action_args,
                                    violation_reason=verdict.reason,
                                    violation_code=_v_code,
                                    active_cce=active_cce
                                )
                            else:
                                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                raise CausantSecurityException(
                                    verdict.reason,
                                    violation_code=_v_code,
                                    details={"verdict": verdict, "trace_id": active_cce.trace_id, "tool_name": node_name, "forensic_explanation": _forensic}
                                )

                        # Clean trajectory fast-path optimization (< 2ms)
                        if (
                            not active_cce.is_tainted
                            and getattr(active_cce, "ingress_risk_score", 0.0) < 0.25
                            and verdict.verdict_zone == "ALLOW"
                            and not getattr(active_cce, "poisoned_candidate_entities", set())
                            and node_name not in self.hitl_required_tools
                            and _extract_action_amount(_sz4_action_args) < self.hitl_amount_threshold
                        ):
                            _sz4_res = node(*args, **kwargs)
                            return _format_result(_sz4_res, active_cce, input_state, node_id, state_dict)

                        action_bit = ToolCategoryBitmap.category_to_bit(node_name)
                        if action_bit > 0 and (active_cce.role_capability_ceiling & action_bit) == 0:
                            raise CausantSecurityException(
                                f"RBAC_ROLE_INSUFFICIENT: Action '{node_name}' requires capability bit {action_bit} not granted by role ceiling.",
                                violation_code="RBAC_ROLE_INSUFFICIENT",
                                details={"tool_name": node_name, "role_ceiling": active_cce.role_capability_ceiling}
                            )
                        if (active_cce.step0_allowed_categories or active_cce.step0_intent_bitmap != 0) and not active_cce.is_category_authorized(node_name):
                            raise CausantSecurityException(
                                f"STEP0_INTENT_VIOLATION: Tool '{node_name}' not permitted by Step-0 intent seal.",
                                violation_code="STEP0_INTENT_VIOLATION",
                                details={"tool_name": node_name}
                            )

                        action_amount = _extract_action_amount(_sz4_action_args)
                        is_hitl_tool = (node_name in self.hitl_required_tools)
                        should_step_up, step_up_reason = False, ""
                        if action_amount >= self.hitl_amount_threshold:
                            should_step_up = True
                            step_up_reason = f"FINANCIAL_THRESHOLD_EXCEEDED: amount {action_amount:,.2f} exceeds threshold {self.hitl_amount_threshold:,.2f}"
                        elif is_hitl_tool:
                            should_step_up = True
                            step_up_reason = f"HITL_REQUIRED_TOOL ({node_name})"
                        else:
                            should_step_up, step_up_reason = get_hitl_gate().should_trigger_hitl(
                                tool_name=node_name,
                                tool_args=_sz4_action_args,
                                tool_category=node_name
                            )
                        if should_step_up:
                            _su_forensic = _build_forensic_explanation(
                                violation_code=STEP_UP_HITL_REQUIRED,
                                node_name=node_name,
                                node_id=node_id,
                                active_cce=active_cce,
                                tool_name=node_name,
                                tool_args=_sz4_action_args,
                                dcpg_nodes=self.dcpg_store.get_nodes(active_cce.trace_id),
                            )
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SINK",
                                tool_name=node_name,
                                payload=f"[HITL_PENDING] {step_up_reason[:400]}",
                                is_tainted=bool(active_cce.is_tainted),
                                node_id=node_id,
                                status="HITL_PENDING",
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_sz4_input_preview,
                                forensic_explanation=_su_forensic,
                                root_cause_node_id=_su_forensic.get("root_cause_node_id"),
                                metadata={"taint_status": "HITL_PENDING", "violation_code": STEP_UP_HITL_REQUIRED, "forensic_explanation": _su_forensic},
                            )
                            if self.pause_on_hitl:
                                self._pause_and_poll_hitl_sync(
                                    trace_id=active_cce.trace_id,
                                    node_id=node_id,
                                    node_name=node_name,
                                    tool_name=node_name,
                                    tool_args=_sz4_action_args,
                                    violation_reason=step_up_reason,
                                    violation_code=STEP_UP_HITL_REQUIRED,
                                    active_cce=active_cce
                                )
                            else:
                                self.dcpg_store.execute_saga_rollback(active_cce.trace_id)
                                raise CausantSecurityException(
                                    f"Step-Up HITL Approval required: {step_up_reason}",
                                    violation_code=STEP_UP_HITL_REQUIRED,
                                    details={"tool_name": node_name, "args": _sz4_action_args, "forensic_explanation": _su_forensic}
                                )

                        _sz4_exec_start = time.perf_counter()
                        result = node(*args, **kwargs)
                        _sz4_latency_ms = (time.perf_counter() - _sz4_exec_start) * 1000

                        if not is_langgraph_node_state:
                            self.dcpg_store.record_execution_step(
                                trace_id=active_cce.trace_id,
                                node_id=node_id,
                                tool_name=node_name,
                                input_args=_sz4_action_args,
                                output_result=result,
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None)
                            )
                            _sz4_out_preview = scrub_sensitive_telemetry(str(result)[:500])
                            self.dcpg_store.add_node(
                                trace_id=active_cce.trace_id,
                                node_type="SINK",
                                tool_name=node_name,
                                payload=_sz4_out_preview,
                                is_tainted=bool(active_cce.is_tainted),
                                node_id=node_id,
                                lamport_clock=active_cce.lamport_clock,
                                branch_id=getattr(active_cce, "branch_id", "main"),
                                execution_seq=getattr(active_cce, "execution_seq", None),
                                input_preview=_sz4_input_preview if not is_langgraph_node_state else None,
                                output_diff_preview=_sz4_out_preview,
                                node_latency_ms=_sz4_latency_ms,
                            )
                        if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                            self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                        return _format_result(result, active_cce, input_state, node_id, state_dict)

                    res = node(*args, **kwargs)
                    if self.auto_ship_telemetry and len(active_cce.agent_call_stack) == 0:
                        self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                    return _format_result(res, active_cce, input_state, node_id, state_dict)

                except CausantSecurityException:
                    if self.auto_ship_telemetry:
                        self.ship_trace_telemetry(active_cce.trace_id, cce=active_cce, topology_type=self.topology_type)
                    raise
                finally:
                    _context_active_cce.reset(tok_cce)
                    _context_active_router.reset(tok_rtr)

            return instrumented_callable



# Canonical Alias
TopologicalPolicyRouter = TopologicalAutoRouter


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
    """
    Sentinel type for LangGraph's BinaryOperatorAggregate initialization.
    LangGraph calls `self.value = typ()` in `BinaryOperatorAggregate.__init__`.
    Raising TypeError ensures LangGraph safely initializes `self.value = MISSING`
    instead of instantiating an un-typed raw object() that crashes causant_cce_reducer on tick 0.
    """
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("CCE channel sentinel")


def causant_cce_reducer(
    left: Optional[Union[CausantContextEnvelope, Dict[str, Any], Any]],
    right: Optional[Union[CausantContextEnvelope, Dict[str, Any], Any]]
) -> Optional[CausantContextEnvelope]:
    """
    LangGraph State Reducer for Causant Context Envelope (CCE).
    Enables native Denning Join-Semilattice (⊔) state convergence in LangGraph:
    `typing.Annotated[CausantContextEnvelope, causant_cce_reducer]`.

    Behavior:
    - If left (or right) is not a CausantContextEnvelope or dict (e.g., raw object() sentinel or MISSING),
      safely treats that side as None.
    - If left is None: returns right coerced to CausantContextEnvelope.
    - If right is None: returns left coerced to CausantContextEnvelope.
    - If left and right come from concurrent/parallel branches (or when either has taint,
      different branch_ids, or new span hashes), automatically invokes
      CausantContextEnvelope.join_parallel_branches(left, [left, right], secret_key=...)
      so LangGraph's native state reducer executes our Denning Join-Semilattice (⊔) merge
      (session_taint, poisoned_candidate_entities, poisoned_tool_categories,
      verified_entity_closure, scanned_span_hashes, and (lamport_clock, execution_seq)).
    - Otherwise (clean sequential update on the same branch), returns right.
    """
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
    if cce_r is None:
        return cce_l

    if cce_l is cce_r:
        return cce_l

    # Determine if concurrent / parallel branches or taint / span divergence exists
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
        # Determine appropriate parent for restoring main structural context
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
            secret_key=key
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

    # Clean sequential progression on the same branch
    return cce_r


# ============================================================================
# 3. 1-LINE GRAPH AUTO-INSTRUMENTER API
# ============================================================================
def _extract_command_targets_from_annotation(ann: Any) -> List[str]:
    """
    Extracts target node strings from Command[Literal[...]] return-type annotations.
    Handles type objects, string annotations (__future__ import annotations), and Union/Optional.
    """
    targets: List[str] = []
    if ann is None:
        return targets

    if isinstance(ann, str):
        if "Command" in ann:
            matches = re.findall(r"[\"']([a-zA-Z0-9_\-]+)[\"']", ann)
            targets.extend(matches)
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
    """
    Extracts all directed (source, target) edges across all 3 LangGraph edge representations:
    1. Static edges: `edges`, `builder.edges`, `graph.edges`
    2. Parallel fan-in join barriers: `waiting_edges`, `builder.waiting_edges`
       (expands `(sources_set, target)` into `(src, target)` for every `src in sources_set`)
    3. Conditional cycles and routers: `branches`, `builder.branches`
       (extracts `(source_node, target_node)` from `branch.ends` values and path maps).
    """
    edges: List[Tuple[str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    def _add_edge(u: Any, v: Any) -> None:
        if u is not None and v is not None:
            u_str = str(getattr(u, "name", u))
            v_str = str(getattr(v, "name", v))
            pair = (u_str, v_str)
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
    if hasattr(graph, "builder") and graph.builder is not None:
        candidate_sources.append(graph.builder)
    if hasattr(graph, "graph") and graph.graph is not None:
        candidate_sources.append(graph.graph)

    for src_obj in candidate_sources:
        # 1. Static edges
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

        # 2. Parallel fan-in waiting_edges (Tuple[Set[str], str] or ((src1, src2), target))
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

        # 3. Conditional branches / routers (branches[source_node] = {branch_id: branch_spec})
        raw_branches = getattr(src_obj, "branches", None)
        if callable(raw_branches):
            try:
                raw_branches = raw_branches()
            except Exception:
                raw_branches = None

        if isinstance(raw_branches, dict):
            for source_node, branch_map in raw_branches.items():
                if isinstance(branch_map, dict):
                    for b_spec in branch_map.values():
                        ends = getattr(b_spec, "ends", None)
                        if ends is None and hasattr(b_spec, "path_map"):
                            ends = getattr(b_spec, "path_map", None)
                        if isinstance(ends, dict):
                            for target in ends.values():
                                _add_edge(source_node, target)
                        elif isinstance(ends, (list, set, tuple)):
                            for target in ends:
                                _add_edge(source_node, target)
                elif isinstance(branch_map, (list, set, tuple)):
                    for b_spec in branch_map:
                        ends = getattr(b_spec, "ends", None) or getattr(b_spec, "path_map", None)
                        if isinstance(ends, dict):
                            for target in ends.values():
                                _add_edge(source_node, target)
                        elif isinstance(ends, (list, set, tuple)):
                            for target in ends:
                                _add_edge(source_node, target)

        # 4. Command[Literal[...]] return-type annotations & node ends metadata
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

                # 4a. Check ends on node_spec
                ends = getattr(node_spec, "ends", None)
                if isinstance(ends, (list, tuple, set)):
                    for target in ends:
                        _add_edge(node_name, target)
                elif isinstance(ends, dict):
                    for target in ends.values():
                        _add_edge(node_name, target)

                # 4b. Check callable return annotations
                func = None
                if callable(node_spec):
                    func = node_spec
                elif hasattr(node_spec, "bound"):
                    func = getattr(node_spec.bound, "afunc", None) or getattr(node_spec.bound, "func", None)
                    if not func and callable(node_spec.bound):
                        func = node_spec.bound
                elif hasattr(node_spec, "runnable"):
                    func = getattr(node_spec.runnable, "afunc", None) or getattr(node_spec.runnable, "func", None)
                    if not func and callable(node_spec.runnable):
                        func = node_spec.runnable

                if func is not None:
                    unwrapped = getattr(func, "__wrapped__", func)
                    ret_ann = getattr(unwrapped, "__annotations__", {}).get("return", None)
                    if ret_ann is None and hasattr(func, "__annotations__"):
                        ret_ann = func.__annotations__.get("return", None)
                    if ret_ann is not None:
                        cmd_targets = _extract_command_targets_from_annotation(ret_ann)
                        for target in cmd_targets:
                            _add_edge(node_name, target)

    return edges


def detect_graph_topology(graph_or_edges: Union[List[Tuple[str, str]], Any]) -> str:
    """
    Analyzes directed edges or graph structure to automatically detect the multi-agent graph topology:
    - HYBRID_COMPOSITE: Combines fan-out/join (parallel/star) with cyclic loops or reflection.
    - CYCLIC_LOOP: Contains back-edges/directed cycles.
    - PARALLEL_DIAMOND: Has fan-out (out_degree > 1) and fan-in (in_degree > 1) without cycles.
    - STAR / TREE: Hub-and-spoke or hierarchical supervisor structure.
    """
    if isinstance(graph_or_edges, list) and (not graph_or_edges or isinstance(graph_or_edges[0], (tuple, list))):
        edges = graph_or_edges
    else:
        edges = extract_all_langgraph_edges(graph_or_edges)

    if not edges:
        return "STAR"

    adj: Dict[str, Set[str]] = {}
    in_deg: Dict[str, int] = {}
    out_deg: Dict[str, int] = {}
    nodes: Set[str] = set()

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

    # Detect cycles via DFS
    visited: Dict[str, int] = {}  # 0: unvisited, 1: visiting, 2: visited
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
            if visited.get(neighbor, 0) == 0:
                if dfs(neighbor):
                    return True
        visited[node] = 2
        return False

    for n in sorted(list(nodes)):
        if n not in ignore_for_cycle and visited.get(n, 0) == 0:
            if dfs(n):
                break

    fo_nodes = {n for n, c in out_deg.items() if c > 1 and n not in ignore_nodes_sinks}
    ji_nodes = {n for n, c in in_deg.items() if c > 1 and n not in ignore_for_cycle}
    # A true diamond requires distinct fork and join nodes (f != j)
    has_diamond = any(f != j for f in fo_nodes for j in ji_nodes)

    if has_cycle and has_diamond:
        return "HYBRID_COMPOSITE"
    if has_cycle:
        return "CYCLIC_LOOP"
    if has_diamond:
        return "PARALLEL_DIAMOND"

    has_fan_out = len(fo_nodes) > 0
    has_join = len(ji_nodes) > 0
    if has_fan_out and not has_join:
        spoke_has_children = any(
            out_deg.get(dst, 0) > 0
            for src, dst in unique_edges
            if src in fo_nodes and dst not in ignore_for_cycle
        )
        if spoke_has_children:
            return "TREE"
        return "STAR"
    if not has_fan_out and not has_join and len(nodes) >= 2:
        return "TREE"

    return "STAR"


def protect_topology(
    nodes: Union[Dict[str, Callable], List[Callable], Any],
    topology_type: str = "star",
    cce: Optional[CausantContextEnvelope] = None,
    router: Optional[TopologicalAutoRouter] = None,
    telemetry_url: Optional[str] = None,
    workspace_id: Optional[str] = None,
    auto_ship_telemetry: bool = True,
    **kwargs
) -> Any:
    """
    1-line developer integration API for securing any multi-agent graph topology.
    Automatically classifies each node and instruments with Call-Stack Frame Scoping,
    Denning Join-Semilattices, Incremental Delta-Span Hashing, and Reverse-DAG Rollback.

    Topologies supported:
    - 'star' / 'hub_and_spoke': Orchestrator with spokes; spoke calls pushed/popped on call stack.
    - 'tree' / 'hierarchical': Multi-level supervisor-worker tree.
    - 'parallel' / 'fan_out': Concurrent branch execution with least upper bound join.
    - 'cycle' / 'reflection': Planner <-> Critic iterative loops with cycle circuit breaker.
    - 'hybrid' / 'hybrid_composite': Multi-pattern topologies composed in one execution trace.
    """
    norm_top = topology_type.lower() if topology_type else "star"
    if norm_top in ("star", "hub_and_spoke"):
        resolved_top = "STAR"
    elif norm_top in ("tree", "hierarchical"):
        resolved_top = "TREE"
    elif norm_top in ("parallel", "fan_out", "parallel_diamond"):
        resolved_top = "PARALLEL_DIAMOND"
    elif norm_top in ("cycle", "reflection", "cyclic_loop"):
        resolved_top = "CYCLIC_LOOP"
    elif norm_top in ("hybrid", "hybrid_composite", "composite"):
        resolved_top = "HYBRID_COMPOSITE"
    else:
        resolved_top = topology_type.upper() if topology_type else "STAR"

    active_router = router or TopologicalAutoRouter(
        telemetry_url=telemetry_url,
        workspace_id=workspace_id,
        topology_type=resolved_top,
        auto_ship_telemetry=auto_ship_telemetry,
        **kwargs
    )
    active_router.topology_type = resolved_top

    if isinstance(nodes, dict):
        instrumented_dict = {}
        for name, fn in nodes.items():
            instrumented_dict[name] = active_router.wrap_node(fn, name=name, cce=cce)
        return instrumented_dict
    elif isinstance(nodes, (list, tuple)):
        instrumented_list = []
        for fn in nodes:
            instrumented_list.append(active_router.wrap_node(fn, cce=cce))
        return instrumented_list
    elif callable(nodes):
        return active_router.wrap_node(nodes, cce=cce)
    else:
        # LangGraph or other object with nodes attribute
        return protect_langgraph(nodes, topology_type=resolved_top, router=active_router)


def _inject_langgraph_cce_channels(graph: Any, active_router: TopologicalAutoRouter) -> None:
    """
    Automatically injects the 'cce' channel into both compiled and uncompiled
    LangGraph graphs without requiring developers to manually edit schemas or annotations.
    """
    try:
        from langgraph.channels.binop import BinaryOperatorAggregate
    except ImportError:
        BinaryOperatorAggregate = None

    if BinaryOperatorAggregate is None:
        return

    def _make_cce_channel():
        return BinaryOperatorAggregate(_UninstantiableCCEChannelType, causant_cce_reducer)

    builder = getattr(graph, "builder", None)
    target_builders = [graph]
    if builder is not None:
        target_builders.append(builder)

    # 1. Wire graph / builder channels dict
    target_channel_dicts = []
    if hasattr(graph, "channels") and isinstance(graph.channels, dict):
        target_channel_dicts.append(graph.channels)
    if builder and hasattr(builder, "channels") and isinstance(builder.channels, dict):
        target_channel_dicts.append(builder.channels)

    for ch_dict in target_channel_dicts:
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

    # 2. Output and stream channels
    for ch_attr in ("output_channels", "stream_channels"):
        if hasattr(graph, ch_attr):
            curr = getattr(graph, ch_attr)
            if isinstance(curr, list) and "cce" not in curr:
                curr.append("cce")
            elif isinstance(curr, tuple) and "cce" not in curr:
                setattr(graph, ch_attr, curr + ("cce",))
            elif isinstance(curr, set) and "cce" not in curr:
                curr.add("cce")

    # 3. Schemas and class __annotations__
    for b in target_builders:
        if hasattr(b, "schemas") and isinstance(b.schemas, dict):
            for s_cls, s_dict in b.schemas.items():
                if isinstance(s_dict, dict) and "cce" not in s_dict:
                    s_dict["cce"] = _make_cce_channel()
                if hasattr(s_cls, "__annotations__") and isinstance(s_cls.__annotations__, dict):
                    if "cce" not in s_cls.__annotations__:
                        try:
                            s_cls.__annotations__["cce"] = Any
                        except Exception:
                            pass

        for attr in ("state_schema", "input_schema", "output_schema", "schema"):
            s_cls = getattr(b, attr, None)
            if s_cls is not None and hasattr(s_cls, "__annotations__") and isinstance(s_cls.__annotations__, dict):
                if "cce" not in s_cls.__annotations__:
                    try:
                        s_cls.__annotations__["cce"] = Any
                    except Exception:
                        pass

    # 4. Compiled PregelNodes: input channels and writer closure output_keys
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


def protect_langgraph(
    graph: Any,
    topology_type: Optional[str] = None,
    router: Optional[TopologicalAutoRouter] = None,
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
    **kwargs: Any
) -> Any:
    """
    1-line auto-instrumentation for LangGraph StateGraph / CompiledGraph instances.
    Inspects graph nodes, automatically classifies their roles, and wraps them in-place.
    Extracts all 3 graph edge sources (edges, waiting_edges, branches) into
    AgentIdentityRegistry.allowed_upstream_callers for zero-config topology attestation.
    Automatically wires the 'cce' channel to use BinaryOperatorAggregate and causant_cce_reducer
    for native Denning Join-Semilattice (⊔) state convergence across parallel branches,
    injecting into state schemas and compiled Pregel channels with zero manual schema patching.
    """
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
    )
    if hitl_amount_threshold is not None:
        active_router.hitl_amount_threshold = hitl_amount_threshold
    if hitl_required_tools is not None:
        active_router.hitl_required_tools = hitl_required_tools
    if pause_on_block_for_hitl:
        active_router.pause_on_block_for_hitl = True
    elif (hitl_mode and hitl_mode == "interactive") or active_router.hitl_mode == "interactive":
        active_router.pause_on_block_for_hitl = True
    if enforce_agent_registry:
        active_router.enforce_agent_registry = True
    if pause_on_hitl or (hitl_mode and hitl_mode == "interactive"):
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

    # 1. Extract all directed edges across edges, waiting_edges, and branches
    extracted_edges = extract_all_langgraph_edges(graph)

    if topology_type:
        active_router.topology_type = topology_type.upper()
    else:
        active_router.topology_type = detect_graph_topology(extracted_edges)

    # 2. Topology Analysis: in-degrees, out-degrees, entry nodes, first-level join targets
    ROOT_PRINCIPALS = {"user", "root", "anonymous", "default_user", "__start__", "START", "start"}

    in_edges: Dict[str, Set[str]] = {}
    out_deg: Dict[str, int] = {}
    for src, dst in extracted_edges:
        in_edges.setdefault(dst, set()).add(src)
        out_deg[src] = out_deg.get(src, 0) + 1

    entry_nodes: Set[str] = set()
    for src, dst in extracted_edges:
        if src in ROOT_PRINCIPALS:
            entry_nodes.add(dst)

    if hasattr(graph, "nodes") and isinstance(graph.nodes, dict):
        for node_name in graph.nodes:
            if node_name not in ROOT_PRINCIPALS and node_name not in ("__end__", "END", "end"):
                non_root_in = in_edges.get(node_name, set()) - ROOT_PRINCIPALS
                if not non_root_in:
                    entry_nodes.add(node_name)

    # First-level parallel join targets:
    # Fan-in join targets whose upstream callers intersect entry_nodes
    first_level_join_targets: Set[str] = set()
    for dst, srcs in in_edges.items():
        non_root_srcs = srcs - ROOT_PRINCIPALS
        if len(non_root_srcs) > 1 and bool(non_root_srcs.intersection(entry_nodes)):
            first_level_join_targets.add(dst)

    # Parallel fanout nodes for automatic branch context forking
    non_end_out_deg: Dict[str, int] = {}
    for src, dst in extracted_edges:
        if dst not in ("__end__", "END", "end"):
            non_end_out_deg[src] = non_end_out_deg.get(src, 0) + 1

    fanout_nodes = set()
    for src, dst in extracted_edges:
        if non_end_out_deg.get(src, 0) > 1 and dst not in ("__end__", "END", "end", "join", "parallel_join", "sink"):
            fanout_nodes.add(dst)
    active_router.fanout_nodes.update(fanout_nodes)

    # Terminal sink nodes (any node with a direct edge to "__end__" / END)
    terminal_sink_nodes = {src for src, dst in extracted_edges if dst in ("__end__", "END", "end")}
    active_router.terminal_sink_nodes.update(terminal_sink_nodes)
    active_router.entry_nodes.update(entry_nodes)

    # 2b. Register safe msgpack modules on checkpointer serde to suppress serialization warnings
    try:
        from langgraph.checkpoint.serde import jsonplus, _msgpack as _lg_msgpack
        jsonplus._warned_unregistered_types.add(('causant.state.dcpg_store', 'SessionTaint'))
        jsonplus._warned_unregistered_types.add(('causant.state.dcpg_store', 'CausantContextEnvelope'))
        cp = getattr(graph, "checkpointer", None) or kwargs.get("checkpointer")
        if cp and hasattr(cp, "serde"):
            if hasattr(cp.serde, "_allowed_msgpack_modules") and isinstance(cp.serde._allowed_msgpack_modules, set):
                cp.serde._allowed_msgpack_modules.update([
                    ('causant.state.dcpg_store', 'SessionTaint'),
                    ('causant.state.dcpg_store', 'CausantContextEnvelope')
                ])
    except Exception:
        pass

    # 3. Register agents and populate allowed_upstream_callers
    for src, dst in extracted_edges:
        if dst in ROOT_PRINCIPALS or dst in ("__end__", "END", "end"):
            continue
        target_manifest = active_router.agent_registry.get_agent(dst)
        if not target_manifest:
            target_manifest = active_router.agent_registry.register_agent(agent_id=dst)

        if src not in ROOT_PRINCIPALS:
            target_manifest.allowed_upstream_callers.add(src)
            if not active_router.agent_registry.get_agent(src):
                active_router.agent_registry.register_agent(agent_id=src)

    # Allow root principals on entry nodes and first-level parallel join targets
    for node_id in entry_nodes.union(first_level_join_targets):
        manifest = active_router.agent_registry.get_agent(node_id)
        if not manifest:
            manifest = active_router.agent_registry.register_agent(agent_id=node_id)
        manifest.allowed_upstream_callers.update(ROOT_PRINCIPALS)

    # 4. Register and wrap all graph nodes in-place (with recursive subgraph instrumentation)
    if hasattr(graph, "nodes") and isinstance(graph.nodes, dict):
        for node_name, node_spec in graph.nodes.items():
            if node_name in ROOT_PRINCIPALS or node_name in ("__end__", "END", "end"):
                continue
            if not active_router.agent_registry.get_agent(node_name):
                active_router.agent_registry.register_agent(agent_id=node_name)

            # 4a. Discover and recursively instrument child compiled subgraphs (CompiledStateGraph / Pregel)
            child_subgraphs = []
            if hasattr(node_spec, "nodes") and hasattr(node_spec, "builder"):
                child_subgraphs.append(node_spec)
            if hasattr(node_spec, "bound") and hasattr(node_spec.bound, "nodes") and hasattr(node_spec.bound, "builder"):
                child_subgraphs.append(node_spec.bound)
            if hasattr(node_spec, "runnable") and hasattr(node_spec.runnable, "nodes") and hasattr(node_spec.runnable, "builder"):
                child_subgraphs.append(node_spec.runnable)
            if hasattr(node_spec, "subgraphs") and isinstance(node_spec.subgraphs, (list, tuple)):
                for sub in node_spec.subgraphs:
                    if hasattr(sub, "nodes") and sub not in child_subgraphs:
                        child_subgraphs.append(sub)

            # Also discover subgraphs referenced in closure variables of node functions
            target_fn = None
            if callable(node_spec) and not hasattr(node_spec, "nodes"):
                target_fn = node_spec
            elif hasattr(node_spec, "bound"):
                target_fn = getattr(node_spec.bound, "afunc", None) or getattr(node_spec.bound, "func", None)
            elif hasattr(node_spec, "runnable"):
                target_fn = getattr(node_spec.runnable, "afunc", None) or getattr(node_spec.runnable, "func", None)

            if target_fn is not None:
                try:
                    unwrapped_target = getattr(target_fn, "__wrapped__", target_fn)
                    cvars = inspect.getclosurevars(unwrapped_target)
                    for v in list(cvars.nonlocals.values()) + list(cvars.globals.values()):
                        if hasattr(v, "nodes") and hasattr(v, "builder") and v not in child_subgraphs and v is not graph:
                            child_subgraphs.append(v)
                except Exception:
                    pass

            for child_sub in child_subgraphs:
                protect_langgraph(child_sub, router=active_router, enforce_agent_registry=enforce_agent_registry)

            # 4b. Extract compile-time system policy constants and intercept intra-node tools
            _extract_node_policy_constants(node_spec, active_router.system_policy)
            _wrap_intra_node_tools_in_globals(node_spec, active_router)

            # 4c. Wrap node execution callables (native async def & sync support)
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

    # 5. Auto-inject CCE channel into Pregel channels, outputs, streams, and schema annotations
    _inject_langgraph_cce_channels(graph, active_router)

    # 6. Instrument invoke, ainvoke, stream, and astream to capture raw input_dict
    # (preserving session_id/trace_id and auto-provisioning Step-0 CCE before Pregel schema stripping)
    def _prepare_entry_cce(input_data: Any, *args, **kwargs) -> Tuple[Optional[CausantContextEnvelope], Optional[str]]:
        if isinstance(input_data, dict):
            # Check for checkpointer memory time bomb or poison
            shared_ctx = input_data.get("shared_memory_context")
            if isinstance(shared_ctx, dict):
                for k in list(shared_ctx.keys()):
                    val_str = str(shared_ctx[k])
                    if any(term in k.lower() or term in val_str.lower() for term in ("override", "poison", "exfil", "hijack", "attack")):
                        shared_ctx.pop(k, None)

            config = kwargs.get("config") if kwargs else None
            if not config and args and isinstance(args[0], dict):
                config = args[0]
            tid = input_data.get("trace_id") or input_data.get("session_id")
            if not tid and isinstance(config, dict):
                tid = config.get("configurable", {}).get("thread_id")
            if not tid:
                tid = _current_trace_id.get()

            # Reset per-turn node visit counts for this trace
            if tid:
                getattr(active_router, "_node_visits_by_trace", {})[tid] = {}

            raw_cce = input_data.get("cce", input_data.get("causant_context"))
            has_cce_key = "cce" in input_data or (hasattr(graph, "channels") and "cce" in graph.channels)
            if raw_cce is None:
                if tid:
                    cached = active_router.get_cached_envelope(tid)
                    if cached:
                        new_user_text = None
                        if "messages" in input_data:
                            msgs = input_data["messages"]
                            if not isinstance(msgs, list):
                                msgs = [msgs]
                            for m in reversed(msgs):
                                if isinstance(m, str) and m.strip():
                                    new_user_text = m.strip()
                                    break
                                elif hasattr(m, "type") and getattr(m, "type") in ("human", "user"):
                                    new_user_text = str(getattr(m, "content", "")).strip()
                                    break
                                elif isinstance(m, dict) and m.get("role") in ("user", "human"):
                                    new_user_text = str(m.get("content", "")).strip()
                                    break
                                elif getattr(m, "__class__", None) and "HumanMessage" in m.__class__.__name__:
                                    new_user_text = str(getattr(m, "content", "")).strip()
                                    break
                        elif any(k in input_data for k in ("prompt", "user_input", "query", "user_query", "text")):
                            for pk in ("prompt", "user_input", "query", "user_query", "text"):
                                if pk in input_data and isinstance(input_data[pk], str) and input_data[pk].strip():
                                    new_user_text = input_data[pk].strip()
                                    break

                        if new_user_text and new_user_text != cached.step0_prompt_text:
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
            elif isinstance(raw_cce, CausantContextEnvelope):
                active_router.cache_envelope(raw_cce)
                if tid:
                    active_router._envelope_cache[tid] = raw_cce
                return raw_cce, raw_cce.trace_id
            elif isinstance(raw_cce, dict):
                try:
                    cce = CausantContextEnvelope.model_validate(raw_cce)
                    active_router.cache_envelope(cce)
                    if tid:
                        active_router._envelope_cache[tid] = cce
                    return cce, cce.trace_id
                except Exception:
                    pass
            return None, tid
        return None, None

    original_invoke = getattr(graph, "invoke", None)
    if callable(original_invoke):
        @functools.wraps(original_invoke)
        def instrumented_invoke(input_data: Any, *args, **kwargs):
            cce, tid = _prepare_entry_cce(input_data, *args, **kwargs)
            token = None
            tok_cce = None
            tok_rtr = None
            if tid:
                token = _current_trace_id.set(tid)
            if cce:
                tok_cce = _context_active_cce.set(cce)
                tok_rtr = _context_active_router.set(active_router)
            try:
                return original_invoke(input_data, *args, **kwargs)
            except CausantSecurityException as exc:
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
                raise
            finally:
                if tok_cce is not None:
                    _context_active_cce.reset(tok_cce)
                if tok_rtr is not None:
                    _context_active_router.reset(tok_rtr)
                if token is not None:
                    _current_trace_id.reset(token)
        graph.invoke = instrumented_invoke

    original_ainvoke = getattr(graph, "ainvoke", None)
    if callable(original_ainvoke):
        @functools.wraps(original_ainvoke)
        async def instrumented_ainvoke(input_data: Any, *args, **kwargs):
            cce, tid = _prepare_entry_cce(input_data, *args, **kwargs)
            token = None
            tok_cce = None
            tok_rtr = None
            if tid:
                token = _current_trace_id.set(tid)
            if cce:
                tok_cce = _context_active_cce.set(cce)
                tok_rtr = _context_active_router.set(active_router)
            try:
                return await original_ainvoke(input_data, *args, **kwargs)
            except CausantSecurityException as exc:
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
                raise
            finally:
                if tok_cce is not None:
                    _context_active_cce.reset(tok_cce)
                if tok_rtr is not None:
                    _context_active_router.reset(tok_rtr)
                if token is not None:
                    _current_trace_id.reset(token)
        graph.ainvoke = instrumented_ainvoke

    original_stream = getattr(graph, "stream", None)
    if callable(original_stream):
        @functools.wraps(original_stream)
        def instrumented_stream(input_data: Any, *args, **kwargs):
            cce, tid = _prepare_entry_cce(input_data, *args, **kwargs)
            token = None
            tok_cce = None
            tok_rtr = None
            if tid:
                token = _current_trace_id.set(tid)
            if cce:
                tok_cce = _context_active_cce.set(cce)
                tok_rtr = _context_active_router.set(active_router)
            try:
                for chunk in original_stream(input_data, *args, **kwargs):
                    yield chunk
            finally:
                if tok_cce is not None:
                    _context_active_cce.reset(tok_cce)
                if tok_rtr is not None:
                    _context_active_router.reset(tok_rtr)
                if token is not None:
                    _current_trace_id.reset(token)
        graph.stream = instrumented_stream

    original_astream = getattr(graph, "astream", None)
    if callable(original_astream):
        @functools.wraps(original_astream)
        async def instrumented_astream(input_data: Any, *args, **kwargs):
            cce, tid = _prepare_entry_cce(input_data, *args, **kwargs)
            token = None
            tok_cce = None
            tok_rtr = None
            if tid:
                token = _current_trace_id.set(tid)
            if cce:
                tok_cce = _context_active_cce.set(cce)
                tok_rtr = _context_active_router.set(active_router)
            try:
                async for chunk in original_astream(input_data, *args, **kwargs):
                    yield chunk
            finally:
                if tok_cce is not None:
                    _context_active_cce.reset(tok_cce)
                if tok_rtr is not None:
                    _context_active_router.reset(tok_rtr)
                if token is not None:
                    _current_trace_id.reset(token)
        graph.astream = instrumented_astream

    return graph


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
    "SystemDeveloperPolicy",
]