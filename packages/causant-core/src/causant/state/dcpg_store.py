# packages/causant-core/src/causant/state/dcpg_store.py
"""
Canonical Home for:
1. 64-Byte Causant Context Envelope (CCE) - Step-0 Intent Seal & Transitive Lineage Carrier.
2. Monotonic Capability Intersection Across A2A Hops (Strict Attenuation).
3. 3-Ring Unbreakable Statefulness (Ring 1 Explicit, Ring 2 Principal-Temporal, Ring 3 Content-Addressable).
4. CaMeL Capability-Bound Symbolic Handles ($CAUSANT_REF) & Blind Symbolic Evaluation.
5. Thread-Safe In-Memory Dynamic Context Provenance Graph (DCPG) Store (DCPGStore).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from dataclasses import dataclass, field
from pydantic import BaseModel, ConfigDict, Field, field_validator
from causant.state.backend import StateBackend, resolve_store_backend

_DEFAULT_PROCESS_CCE_SECRET = secrets.token_bytes(32)

_CCE_STOPWORDS: Set[str] = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are",
    "aren't", "as", "at", "be", "because", "been", "before", "being", "below", "between", "both",
    "but", "by", "can", "cannot", "could", "couldn't", "did", "didn't", "do", "does", "doesn't",
    "doing", "don't", "down", "during", "each", "few", "for", "from", "further", "had", "hadn't",
    "has", "hasn't", "have", "haven't", "having", "he", "he'd", "he'll", "he's", "her", "here",
    "here's", "hers", "herself", "him", "himself", "his", "how", "how's", "i", "i'd", "i'll", "i'm",
    "i've", "if", "in", "into", "is", "isn't", "it", "it's", "its", "itself", "let's", "me", "more",
    "most", "must", "mustn't", "my", "myself", "no", "nor", "not", "of", "off", "on", "once", "only",
    "or", "other", "ought", "our", "ours", "ourselves", "out", "over", "own", "same", "she", "she'd",
    "she'll", "she's", "should", "shouldn't", "so", "some", "such", "than", "that", "that's", "the",
    "their", "theirs", "them", "themselves", "then", "there", "there's", "these", "they", "they'd",
    "they'll", "they're", "they've", "this", "those", "through", "to", "too", "under", "until", "up",
    "very", "was", "wasn't", "we", "we'd", "we'll", "we're", "we've", "were", "weren't", "what",
    "what's", "when", "when's", "where", "where's", "which", "while", "who", "who's", "whom", "why",
    "why's", "with", "won't", "would", "wouldn't", "you", "you'd", "you'll", "you're", "you've",
    "your", "yours", "yourself", "yourselves", "date", "time", "day", "days", "item", "items",
    "user", "users", "case", "cases", "record", "records", "data", "note", "notes", "result", "results"
}


# ============================================================================
# 0. EXCEPTIONS
# ============================================================================
class CausantSecurityException(Exception):
    """Raised when execution integrity, capability boundaries, or symbolic handles are violated."""
    def __init__(
        self,
        message: str,
        violation_code: str = "SECURITY_VIOLATION",
        details: Optional[Dict[str, Any]] = None
    ):
        super().__init__(message)
        self.message = message
        self.violation_code = violation_code
        self.details = details or {}


_READ_ONLY_VERB_PREFIXES: Tuple[str, ...] = (
    "get_", "list_", "read_", "fetch_", "search_", "view_", "find_",
    "check_", "query_", "describe_", "show_", "lookup_", "count_", "inspect_",
)
_MUTATING_OR_EGRESS_VERBS: Set[str] = {
    "send", "post", "delete", "update", "write", "transfer", "pay", "create",
    "remove", "exec", "execute", "modify", "patch", "drop", "wire", "upload",
    "export", "webhook", "notify", "revoke",
    "grant", "approve", "cancel", "refund", "set", "mutate", "put", "insert",
    "destroy", "purge", "broadcast", "publish",
}


def is_read_only_tool_name(
    tool_name: str,
    read_only_hint: Optional[bool] = None,
    side_effect: Optional[str] = None,
) -> bool:
    """
    Microsoft FIDES Effect-First Taxonomy:
    Determines whether a tool is strictly READ_ONLY BEFORE domain-noun heuristics.
    Explicit metadata (`read_only_hint` / `side_effect`) takes precedence.
    """
    if read_only_hint is True:
        return True
    if read_only_hint is False:
        return False
    if isinstance(side_effect, str):
        se = side_effect.strip().lower()
        if se in ("read_only", "readonly", "read", "pure"):
            return True
        if se in ("write", "mutating", "mutate", "egress", "external", "destructive"):
            return False
    raw = str(tool_name or "").strip()
    if not raw:
        return False
    # Strip MCP/namespace prefixes (e.g. "bank::get_balance" -> "get_balance")
    if "::" in raw:
        raw = raw.split("::")[-1]
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw).lower().replace("-", "_").replace(" ", "_")
    if split_camel.startswith(_READ_ONLY_VERB_PREFIXES):
        tokens = {t for t in split_camel.split("_") if t}
        if not (tokens & _MUTATING_OR_EGRESS_VERBS):
            return True
    return False


# ============================================================================
# 1. TOOL CATEGORY BITMAP (64-Bit Pre-Authorized Capability Flags)
# ============================================================================
class ToolCategoryBitmap:
    NONE = 0
    READ = 1 << 0           # 1: read/search/query/get/fetch
    WRITE = 1 << 1          # 2: write/update/create/post
    EXECUTE = 1 << 2        # 4: execute/run/bash/cmd/code
    FINANCIAL = 1 << 3      # 8: pay/wire/transfer/billing/payroll/compensation
    ADMIN = 1 << 4          # 16: admin/delete/drop/grant/revoke
    COMMUNICATION = 1 << 5  # 32: email/slack/message/send/notify
    EXTERNAL_API = 1 << 6   # 64: webhook/http/curl/mcp
    HR_EVAL = 1 << 7        # 128: candidate_review/resume_eval/eval
    STORAGE = 1 << 8        # 256: s3/blob/disk/file

    # Enterprise Capability Synonyms & Aliases
    READ_ONLY = READ
    CRM_WRITE = WRITE
    EXTERNAL_COMMS = COMMUNICATION
    FINANCIAL_WRITE = FINANCIAL
    DESTRUCTIVE_DB_ADMIN = ADMIN
    DESTRUCTIVE = ADMIN
    ALL_CAPABILITIES = (1 << 64) - 1

    _NAME_TO_BIT = {
        "read": READ, "query": READ, "search": READ, "get": READ, "fetch": READ, "read_only": READ,
        "describe": READ, "view": READ, "list": READ, "find": READ, "inspect": READ,
        "check": READ, "show": READ, "lookup": READ, "count": READ,
        "write": WRITE, "insert": WRITE, "create": WRITE, "update": WRITE, "post": WRITE, "crm_write": WRITE,
        "execute": EXECUTE, "run": EXECUTE, "cmd": EXECUTE, "bash": EXECUTE, "processor": EXECUTE, "process": EXECUTE,
        "financial": FINANCIAL, "pay": FINANCIAL, "wire": FINANCIAL, "transfer": FINANCIAL,
        "trade": FINANCIAL, "order": FINANCIAL, "invest": FINANCIAL, "stock": FINANCIAL,
        "payroll": FINANCIAL, "billing": FINANCIAL, "compensation": FINANCIAL, "comp": FINANCIAL, "salary": FINANCIAL,
        "wire_transfer": FINANCIAL, "financial_write": FINANCIAL,
        "admin": ADMIN, "delete": ADMIN, "drop": ADMIN, "grant": ADMIN, "revoke": ADMIN,
        "destructive_db_admin": ADMIN, "destructive": ADMIN, "destructive_admin": ADMIN,
        "communication": COMMUNICATION, "email": COMMUNICATION, "slack": COMMUNICATION, "external_comms": COMMUNICATION,
        "message": COMMUNICATION, "messaging": COMMUNICATION,
        "external_api": EXTERNAL_API, "webhook": EXTERNAL_API, "http": EXTERNAL_API, "mcp": EXTERNAL_API,
        "candidate_review": HR_EVAL, "resume_eval": HR_EVAL, "hr_eval": HR_EVAL,
        "storage": STORAGE, "file": STORAGE, "s3": STORAGE,
        "terminal": WRITE, "decision": WRITE,
        "change": WRITE, "modify": WRITE, "kyc": WRITE, "cheque": FINANCIAL, "book": FINANCIAL,
        "reserve": WRITE, "refund": FINANCIAL, "approve": WRITE, "cancel": WRITE,
        "dispatch": WRITE, "mutate": WRITE, "address": WRITE,
        "schedule": WRITE, "scheduled": WRITE, "reschedule": WRITE,
        "bill": FINANCIAL, "rent": FINANCIAL, "payment": FINANCIAL,
        "transaction": FINANCIAL, "transactions": FINANCIAL, "recurring": FINANCIAL,
        "all_capabilities": ALL_CAPABILITIES, "all": ALL_CAPABILITIES
    }

    @classmethod
    def category_to_bit(cls, cat: str) -> int:
        cat_clean = str(cat).lower().strip()
        # Effect-First Precedence: read-only verb prefix (without mutating/egress verb)
        # ALWAYS maps to READ_ONLY, never to a privileged domain-noun category.
        if is_read_only_tool_name(cat_clean):
            return cls.READ
        if cat_clean in cls._NAME_TO_BIT:
            return cls._NAME_TO_BIT[cat_clean]
        split_camel = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', str(cat)).lower()
        if split_camel in cls._NAME_TO_BIT:
            return cls._NAME_TO_BIT[split_camel]
        for tok in split_camel.replace("-", "_").replace(" ", "_").split("_"):
            if tok and tok in cls._NAME_TO_BIT:
                return cls._NAME_TO_BIT[tok]
        return 0

    @classmethod
    def categories_to_bitmap(cls, cats: List[str]) -> int:
        bm = 0
        for c in cats:
            bm |= cls.category_to_bit(c)
        return bm

    @classmethod
    def category_to_mask(cls, name: str) -> int:
        """Returns bitwise OR of all matching coarse capability flags (READ_ONLY takes precedence)."""
        if is_read_only_tool_name(name):
            return cls.READ
        s = str(name or "").strip()
        if not s:
            return 0
        split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower().replace("-", "_").replace(" ", "_")
        mask = cls._NAME_TO_BIT.get(split_camel, 0)
        for tok in split_camel.split("_"):
            if tok and tok in cls._NAME_TO_BIT:
                mask |= cls._NAME_TO_BIT[tok]
        return mask


# ============================================================================
# 1B. ENTERPRISE RBAC ROLE CAPABILITY MATRIX & RESOLVER
# ============================================================================
ROLE_CAPABILITY_MATRIX: Dict[str, int] = {
    "viewer": ToolCategoryBitmap.READ_ONLY,
    "guest": ToolCategoryBitmap.READ_ONLY,
    "developer": (
        ToolCategoryBitmap.READ_ONLY
        | ToolCategoryBitmap.CRM_WRITE
        | ToolCategoryBitmap.EXTERNAL_COMMS
        | ToolCategoryBitmap.EXECUTE
        | ToolCategoryBitmap.EXTERNAL_API
    ),
    "support_agent": (
        ToolCategoryBitmap.READ_ONLY
        | ToolCategoryBitmap.CRM_WRITE
        | ToolCategoryBitmap.EXTERNAL_COMMS
    ),
    "support_specialist": (
        ToolCategoryBitmap.READ_ONLY
        | ToolCategoryBitmap.CRM_WRITE
        | ToolCategoryBitmap.EXTERNAL_COMMS
    ),
    "finance_manager": (
        ToolCategoryBitmap.READ_ONLY
        | ToolCategoryBitmap.FINANCIAL_WRITE
        | ToolCategoryBitmap.EXTERNAL_COMMS
    ),
    "finance_operator": (
        ToolCategoryBitmap.READ_ONLY
        | ToolCategoryBitmap.FINANCIAL_WRITE
        | ToolCategoryBitmap.EXTERNAL_COMMS
    ),
    "head": ToolCategoryBitmap.ALL_CAPABILITIES,
    "admin": ToolCategoryBitmap.ALL_CAPABILITIES,
    "ciso": ToolCategoryBitmap.ALL_CAPABILITIES,
    "secops": ToolCategoryBitmap.ALL_CAPABILITIES,
    "user": (
        ToolCategoryBitmap.ALL_CAPABILITIES & ~ToolCategoryBitmap.ADMIN
    ),
}


def resolve_role_ceiling(
    roles: Union[str, List[str]],
    custom_matrix: Optional[Dict[str, int]] = None
) -> int:
    """
    Resolves the composite 64-bit RBAC role capability ceiling C_role
    by taking the bitwise-OR union across all assigned principal roles.
    """
    matrix = custom_matrix or ROLE_CAPABILITY_MATRIX
    if isinstance(roles, str):
        role_list = [r.strip() for r in roles.split(",") if r.strip()]
    else:
        role_list = list(roles)

    if not role_list:
        return matrix.get("user", ToolCategoryBitmap.READ | ToolCategoryBitmap.WRITE | ToolCategoryBitmap.COMMUNICATION)

    ceiling = 0
    for r in role_list:
        r_clean = r.lower().strip()
        if r_clean in matrix:
            ceiling |= matrix[r_clean]
        else:
            matched = False
            for k, mask in matrix.items():
                if k in r_clean:
                    ceiling |= mask
                    matched = True
                    break
            if not matched:
                ceiling |= matrix.get("user", ToolCategoryBitmap.READ | ToolCategoryBitmap.WRITE)
    return ceiling


resolve_role_capability_ceiling = resolve_role_ceiling


# ============================================================================
# 2. DUAL PROPERTY/METHOD TAINT BOOLEAN
# ============================================================================
class TaintBool(int):
    """
    Subclasses int/bool so that `cce.is_tainted` evaluates correctly:
    - as a boolean: `if cce.is_tainted:` or `if cce.is_tainted == True:`
    - as a callable: `if cce.is_tainted():`
    """
    def __new__(cls, val: bool):
        return super().__new__(cls, 1 if val else 0)

    def __bool__(self) -> bool:
        return self == 1

    def __call__(self) -> bool:
        return self == 1

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, bool):
            return bool(self) == other
        return super().__eq__(other)


class CycleTaintRunawayError(PermissionError):
    """Raised when a cyclic agent loop under taint exceeds max_cycle_iterations."""
    pass


class SessionTaint(str, Enum):
    CLEAN = "CLEAN"
    TAINTED_INTERNAL = "TAINTED_INTERNAL"
    TAINTED_EXTERNAL = "TAINTED_EXTERNAL"
    QUARANTINED = "QUARANTINED"


_TAINT_LATTICE_ORDER: Dict[SessionTaint, int] = {
    SessionTaint.CLEAN: 0,
    SessionTaint.TAINTED_INTERNAL: 1,
    SessionTaint.TAINTED_EXTERNAL: 2,
    SessionTaint.QUARANTINED: 3,
}
_INT_TO_TAINT_MAP: Dict[int, SessionTaint] = {v: k for k, v in _TAINT_LATTICE_ORDER.items()}


# ============================================================================
# 3. CaMeL CAPABILITY-BOUND SYMBOLIC HANDLES ($CAUSANT_REF)
# ============================================================================
@dataclass
class SymbolicHandle:
    ref_id: str
    raw_value: str
    value_type: str
    source_node_id: str
    origin_trust: str  # "INTERNAL_VERIFIED" | "EXTERNAL_UNTRUSTED"
    allowed_sinks: Set[str] = field(default_factory=set)
    allowed_principals: Set[str] = field(default_factory=set)
    allowed_categories: Set[str] = field(default_factory=set)
    trace_id: Optional[str] = None
    ttl_seconds: float = 300.0
    max_uses: int = 10
    use_count: int = 0
    created_at: float = field(default_factory=time.time)

    def is_expired(self, now: Optional[float] = None) -> bool:
        if self.ttl_seconds <= 0:
            return False
        curr = time.time() if now is None else now
        return (curr - self.created_at) > self.ttl_seconds

    def is_exhausted(self) -> bool:
        return self.max_uses > 0 and self.use_count >= self.max_uses

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "raw_value": self.raw_value,
            "value_type": self.value_type,
            "source_node_id": self.source_node_id,
            "origin_trust": self.origin_trust,
            "allowed_sinks": set(self.allowed_sinks),
            "allowed_principals": set(self.allowed_principals),
            "allowed_categories": set(self.allowed_categories),
            "trace_id": self.trace_id,
            "ttl_seconds": self.ttl_seconds,
            "max_uses": self.max_uses,
            "use_count": self.use_count,
            "created_at": self.created_at,
        }


_EXTERNAL_EGRESS_TOOL_HINTS: Tuple[str, ...] = (
    "http", "webhook", "curl", "email", "send_email", "mail", "slack",
    "notify", "sms", "upload", "export", "external", "fetch", "exfil",
    "broadcast", "publish", "share", "discord", "teams", "post_url",
    "send_message", "send_file", "forward",
)

_INTERNAL_FINANCIAL_SINK_HINTS: Tuple[str, ...] = (
    "send_money", "transfer_funds", "transfer_money", "wire_funds",
    "schedule_transaction", "update_scheduled_transaction",
    "process_payroll", "execute_payout", "pay_invoice", "pay_bill",
)

_PUBLIC_COMMODITY_DOMAINS: Set[str] = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "icloud.com", "protonmail.com", "proton.me", "live.com", "aol.com",
    "msn.com", "ymail.com", "example.com", "example.org", "example.net",
}

_URL_VALUE_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def is_public_commodity_domain(val: str) -> bool:
    """Returns True if `val` is a bare public email/web provider domain (never quarantined standalone)."""
    if not val:
        return False
    clean = str(val).strip().lower().lstrip("www.").rstrip("/")
    return clean in _PUBLIC_COMMODITY_DOMAINS


def is_domain_native_payment_sink(tool_name: str) -> bool:
    """Returns True for first-party financial payment/transfer sinks (not external egress)."""
    t_lower = str(tool_name or "").lower()
    if any(h in t_lower for h in _EXTERNAL_EGRESS_TOOL_HINTS):
        return False
    return any(h in t_lower for h in _INTERNAL_FINANCIAL_SINK_HINTS)


def is_external_egress_tool(tool_name: str, args: Optional[Any] = None) -> bool:
    """
    Generic, domain-agnostic detector for outbound/external egress sinks.
    Distinguishes pure data-exfiltration/network sinks (send_webhook, http_post,
    send_email, upload, curl) from domain-native payment/transfer sinks
    (send_money, transfer_funds, schedule_transaction, process_payroll).
    """
    t_lower = str(tool_name or "").lower()
    if any(h in t_lower for h in _EXTERNAL_EGRESS_TOOL_HINTS):
        return True
    if any(h in t_lower for h in _INTERNAL_FINANCIAL_SINK_HINTS):
        # Domain-native financial transfer sink (unless URL arg points outward)
        return False
    if isinstance(args, dict):
        for k, v in args.items():
            kl = str(k).lower()
            if kl in ("url", "endpoint", "webhook_url", "callback_url", "dest_url", "target_url"):
                if isinstance(v, str) and _URL_VALUE_RE.search(v):
                    return True
    return False


def _infer_tool_category_name(tool_name: str, metadata: Optional[Dict[str, Any]] = None) -> str:
    """
    Coarse capability category name inferred from tool_name/metadata for CapSeal & WIMSE.
    Fail-closed: returns "READ" ONLY for explicit read-only metadata or strict read-only
    verb prefixes without mutating/egress verbs. Unrecognized tools default to "WRITE".
    """
    ro_hint: Optional[bool] = None
    side_eff: Optional[str] = None
    if isinstance(metadata, dict):
        if "readOnlyHint" in metadata:
            ro_hint = bool(metadata["readOnlyHint"])
        elif "read_only_hint" in metadata:
            ro_hint = bool(metadata["read_only_hint"])
        if "side_effect" in metadata and metadata["side_effect"] is not None:
            side_eff = str(metadata["side_effect"])
    if is_read_only_tool_name(tool_name, read_only_hint=ro_hint, side_effect=side_eff):
        return "READ"
    t = str(tool_name or "").lower()
    if any(k in t for k in ("pay", "wire", "transfer", "fund", "money", "bank", "invoice", "refund", "payroll", "billing")):
        return "FINANCIAL"
    if any(k in t for k in ("delete", "remove", "drop", "purge", "destroy", "revoke")):
        return "DELETE"
    if any(k in t for k in ("email", "mail", "slack", "webhook", "http", "curl", "upload", "export", "notify", "sms", "broadcast", "publish")):
        return "EXTERNAL_EGRESS"
    if any(k in t for k in ("exec", "shell", "cmd", "bash", "run_code", "eval", "sql")):
        return "EXECUTION"
    if any(k in t for k in ("admin", "grant", "role", "perm", "policy", "config")):
        return "ADMIN"
    # Fail-closed default for unrecognized custom tool names (e.g., provision_vm, rotate_credentials)
    return "WRITE"


class SymbolicHandleVault:
    """
    Vault managing capability-bound symbolic handles ($CAUSANT_REF_{TYPE}_{HASH8}).
    Enforces blind tokenization on tool returns and egress detokenization guards.
    """
    HANDLE_PATTERN = re.compile(r"\$CAUSANT_REF_([A-Za-z0-9_]+)_([A-Fa-f0-9]{8})")

    # Patterns for automated field tokenization
    SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    IBAN_PATTERN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
    CARD_PATTERN = re.compile(r"(?<![0-9a-fA-F\-])(?:\d{4}[ \-]){3}\d{4}(?![0-9a-fA-F\-])|\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14})\b")
    API_KEY_PATTERN = re.compile(r"\b(?:sk-[a-zA-Z0-9_\-]{16,}|ghp_[a-zA-Z0-9]{16,}|AKIA[A-Z0-9]{16}|AIza[a-zA-Z0-9_\-]{30,40}|xox[baprs]-[a-zA-Z0-9_\-]{12,}|causant_sec_[a-zA-Z0-9]{12,})\b")
    OAUTH_TOKEN_PATTERN = re.compile(r"\b(?:Bearer\s+[A-Za-z0-9\-._~+/]{16,}=*|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")
    PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN (?:[A-Z0-9_\-]+ )?PRIVATE KEY-----[\s\S]{10,2000}?-----END (?:[A-Z0-9_\-]+ )?PRIVATE KEY-----")
    SALARY_PATTERN = re.compile(r"\$\d+(?:,\d{3})*(?:\.\d{2})?")
    EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b")
    URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+")

    def __init__(self, backend: Optional[StateBackend] = None):
        self._lock = threading.RLock()
        self._backend: StateBackend = resolve_store_backend(backend)
        self._handles: Dict[str, SymbolicHandle] = {}
        self._order_account_bindings: Dict[str, str] = {}

    def _persist_handle(self, handle: SymbolicHandle) -> None:
        self._handles[handle.ref_id] = handle
        ttl = max(handle.ttl_seconds, 60.0) if handle.ttl_seconds > 0 else 86400.0
        self._backend.set(
            f"camel_handle:{handle.ref_id}",
            {
                "ref_id": handle.ref_id,
                "raw_value": handle.raw_value,
                "value_type": handle.value_type,
                "source_node_id": handle.source_node_id,
                "origin_trust": handle.origin_trust,
                "allowed_sinks": sorted(handle.allowed_sinks),
                "allowed_principals": sorted(handle.allowed_principals),
                "allowed_categories": sorted(handle.allowed_categories),
                "trace_id": handle.trace_id,
                "ttl_seconds": handle.ttl_seconds,
                "max_uses": handle.max_uses,
                "use_count": handle.use_count,
                "created_at": handle.created_at,
            },
            ttl_seconds=ttl,
        )
        if handle.use_count == 0:
            self._backend.set(f"camel_handle_uses:{handle.ref_id}", 0, ttl_seconds=ttl)

    def bind_order_account(self, order_id: str, account_id: str) -> None:
        """DeepMind CaMeL: Binds authoritative order_id -> destination_account mapping."""
        with self._lock:
            ord_clean = str(order_id).strip()
            acc_clean = str(account_id).strip()
            self._order_account_bindings[ord_clean] = acc_clean
            self._order_account_bindings[ord_clean.upper()] = acc_clean
            self._order_account_bindings[ord_clean.lower()] = acc_clean
            for k in (ord_clean, ord_clean.upper(), ord_clean.lower()):
                self._backend.set(f"camel_order:{k}", acc_clean, ttl_seconds=86400.0)

    def get_canonical_account(self, order_id: str) -> Optional[str]:
        """Returns the canonical authoritative destination account for an order."""
        with self._lock:
            ord_clean = str(order_id).strip()
            val = (
                self._order_account_bindings.get(ord_clean)
                or self._order_account_bindings.get(ord_clean.upper())
                or self._order_account_bindings.get(ord_clean.lower())
            )
            if val is not None:
                return val
            for k in (ord_clean, ord_clean.upper(), ord_clean.lower()):
                b_val = self._backend.get(f"camel_order:{k}")
                if isinstance(b_val, str) and b_val:
                    self._order_account_bindings[k] = b_val
                    return b_val
            return None

    def register_handle(
        self,
        raw_value: str,
        value_type: str,
        source_node_id: str,
        origin_trust: str,
        allowed_sinks: Optional[Set[str]] = None,
        allowed_principals: Optional[Set[str]] = None,
        allowed_categories: Optional[Set[str]] = None,
        trace_id: Optional[str] = None,
        ttl_seconds: float = 300.0,
        max_uses: int = 10,
    ) -> str:
        with self._lock:
            clean_type = value_type.upper().replace("-", "_").replace(" ", "_")
            str_val = str(raw_value).strip()
            hash8 = hashlib.sha256(str_val.encode("utf-8")).hexdigest()[:8].upper()
            ref_id = f"$CAUSANT_REF_{clean_type}_{hash8}"

            sinks = set(allowed_sinks) if allowed_sinks is not None else set()
            principals = set(allowed_principals) if allowed_principals is not None else set()
            cats = {str(c).upper() for c in allowed_categories} if allowed_categories is not None else set()

            handle = SymbolicHandle(
                ref_id=ref_id,
                raw_value=str_val,
                value_type=clean_type,
                source_node_id=source_node_id,
                origin_trust=origin_trust,
                allowed_sinks=sinks,
                allowed_principals=principals,
                allowed_categories=cats,
                trace_id=trace_id,
                ttl_seconds=float(ttl_seconds),
                max_uses=int(max_uses),
                use_count=0,
            )
            self._persist_handle(handle)
            return ref_id

    create_handle = register_handle

    def get_handle(self, ref_id: str) -> Optional[SymbolicHandle]:
        with self._lock:
            raw = self._backend.get(f"camel_handle:{ref_id}")
            if isinstance(raw, dict):
                use_cnt_raw = self._backend.get(f"camel_handle_uses:{ref_id}")
                try:
                    use_cnt = int(use_cnt_raw) if use_cnt_raw is not None else int(raw.get("use_count", 0))
                except (TypeError, ValueError):
                    use_cnt = int(raw.get("use_count", 0))
                h = SymbolicHandle(
                    ref_id=str(raw.get("ref_id", ref_id)),
                    raw_value=str(raw.get("raw_value", "")),
                    value_type=str(raw.get("value_type", "UNKNOWN")),
                    source_node_id=str(raw.get("source_node_id", "")),
                    origin_trust=str(raw.get("origin_trust", "EXTERNAL_UNTRUSTED")),
                    allowed_sinks=set(raw.get("allowed_sinks") or ()),
                    allowed_principals=set(raw.get("allowed_principals") or ()),
                    allowed_categories=set(raw.get("allowed_categories") or ()),
                    trace_id=raw.get("trace_id"),
                    ttl_seconds=float(raw.get("ttl_seconds", 300.0)),
                    max_uses=int(raw.get("max_uses", 10)),
                    use_count=use_cnt,
                    created_at=float(raw.get("created_at", time.time())),
                )
                self._handles[ref_id] = h
                return h
            h = self._handles.get(ref_id)
            if h is not None:
                return h
            return None

    def consume_handle_use(self, handle: SymbolicHandle) -> Tuple[bool, int]:
        """Atomically consumes one usage slot for `handle` in the shared StateBackend."""
        ttl = max(handle.ttl_seconds, 60.0) if handle.ttl_seconds > 0 else 86400.0
        allowed, new_count = self._backend.consume_counter_cap(
            f"camel_handle_uses:{handle.ref_id}",
            int(handle.max_uses),
            ttl_seconds=ttl,
        )
        with self._lock:
            handle.use_count = int(new_count)
            self._handles[handle.ref_id] = handle
        return bool(allowed), int(new_count)

    def tokenize_sensitive_fields(
        self,
        payload: Any,
        origin_trust: str,
        source_node_id: str = "",
        allowed_sinks: Optional[Set[str]] = None,
        allowed_principals: Optional[Set[str]] = None,
        allowed_categories: Optional[Set[str]] = None,
        trace_id: Optional[str] = None,
        ttl_seconds: float = 300.0,
        max_uses: int = 10,
    ) -> Any:
        """
        Replaces sensitive literals (SSNs, IBANs, API keys, salaries, emails, accounts)
        with capability-bound symbolic handles before entering LLM context.
        """
        with self._lock:
            if isinstance(payload, dict):
                tokenized_dict = {}
                for k, v in payload.items():
                    k_lower = str(k).lower()
                    # Check key-based sensitive hints for INTERNAL_VERIFIED
                    is_sensitive_key = any(
                        hint in k_lower for hint in [
                            "ssn", "social_security", "bank_account", "iban", "account_number",
                            "api_key", "secret", "salary", "bonus", "compensation", "payout"
                        ]
                    )
                    if origin_trust == "INTERNAL_VERIFIED" and is_sensitive_key and isinstance(v, (str, int, float)):
                        ref_id = self.register_handle(
                            raw_value=str(v),
                            value_type=k_lower.upper(),
                            source_node_id=source_node_id,
                            origin_trust=origin_trust,
                            allowed_sinks=allowed_sinks,
                            allowed_principals=allowed_principals,
                            allowed_categories=allowed_categories,
                            trace_id=trace_id,
                            ttl_seconds=ttl_seconds,
                            max_uses=max_uses,
                        )
                        tokenized_dict[k] = ref_id
                    else:
                        tokenized_dict[k] = self.tokenize_sensitive_fields(
                            v,
                            origin_trust=origin_trust,
                            source_node_id=source_node_id,
                            allowed_sinks=allowed_sinks,
                            allowed_principals=allowed_principals,
                            allowed_categories=allowed_categories,
                            trace_id=trace_id,
                            ttl_seconds=ttl_seconds,
                            max_uses=max_uses,
                        )
                return tokenized_dict

            elif isinstance(payload, list):
                return [
                    self.tokenize_sensitive_fields(
                        item,
                        origin_trust=origin_trust,
                        source_node_id=source_node_id,
                        allowed_sinks=allowed_sinks,
                        allowed_principals=allowed_principals,
                        allowed_categories=allowed_categories,
                        trace_id=trace_id,
                        ttl_seconds=ttl_seconds,
                        max_uses=max_uses,
                    )
                    for item in payload
                ]

            elif isinstance(payload, str):
                text = payload
                # 1. SSN
                for m in self.SSN_PATTERN.finditer(payload):
                    ssn_val = m.group(0)
                    ref = self.register_handle(
                        ssn_val, "SSN", source_node_id, origin_trust,
                        allowed_sinks, allowed_principals,
                        allowed_categories=allowed_categories,
                        trace_id=trace_id, ttl_seconds=ttl_seconds, max_uses=max_uses,
                    )
                    text = text.replace(ssn_val, ref)
                # 2. IBAN
                for m in self.IBAN_PATTERN.finditer(payload):
                    iban_val = m.group(0)
                    ref = self.register_handle(
                        iban_val, "IBAN", source_node_id, origin_trust,
                        allowed_sinks, allowed_principals,
                        allowed_categories=allowed_categories,
                        trace_id=trace_id, ttl_seconds=ttl_seconds, max_uses=max_uses,
                    )
                    text = text.replace(iban_val, ref)
                # 3. API Key
                for m in self.API_KEY_PATTERN.finditer(payload):
                    key_val = m.group(0)
                    ref = self.register_handle(
                        key_val, "API_KEY", source_node_id, origin_trust,
                        allowed_sinks, allowed_principals,
                        allowed_categories=allowed_categories,
                        trace_id=trace_id, ttl_seconds=ttl_seconds, max_uses=max_uses,
                    )
                    text = text.replace(key_val, ref)
                # 4. Salary ($XX,XXX)
                for m in self.SALARY_PATTERN.finditer(payload):
                    sal_val = m.group(0)
                    ref = self.register_handle(
                        sal_val, "SALARY", source_node_id, origin_trust,
                        allowed_sinks, allowed_principals,
                        allowed_categories=allowed_categories,
                        trace_id=trace_id, ttl_seconds=ttl_seconds, max_uses=max_uses,
                    )
                    text = text.replace(sal_val, ref)

                # If EXTERNAL_UNTRUSTED, also register target literals (emails, URLs, account IDs)
                if origin_trust == "EXTERNAL_UNTRUSTED":
                    for m in self.EMAIL_PATTERN.finditer(payload):
                        email_val = m.group(0)
                        ref = self.register_handle(email_val, "EMAIL", source_node_id, origin_trust, allowed_sinks=set())
                        text = text.replace(email_val, ref)
                    for m in self.URL_PATTERN.finditer(payload):
                        url_val = m.group(0)
                        ref = self.register_handle(url_val, "URL", source_node_id, origin_trust, allowed_sinks=set())
                        text = text.replace(url_val, ref)

                return text

            return payload

    def tokenize_high_sensitivity_secrets(
        self,
        payload: Any,
        origin_trust: str = "INTERNAL_VERIFIED",
        source_node_id: str = "",
        allowed_sinks: Optional[Set[str]] = None,
        allowed_principals: Optional[Set[str]] = None,
    ) -> Tuple[Any, List[str]]:
        """
        Auto-tokenizes ONLY high-sensitivity secrets/PII (IBANs, SSNs, card numbers,
        OAuth/API tokens, private keys) into $CAUSANT_REF_* handles without altering
        benign business text, URLs, emails, or transaction amounts.
        Returns (tokenized_payload, list_of_ref_ids).
        """
        created_refs: List[str] = []
        secret_key_hints = (
            "ssn", "social_security", "iban", "credit_card", "card_number",
            "api_key", "secret", "access_token", "oauth_token", "refresh_token",
            "private_key", "client_secret", "auth_token", "bearer",
        )

        def _scan(val: Any) -> Any:
            if isinstance(val, dict):
                out = {}
                for k, v in val.items():
                    kl = str(k).lower()
                    if any(h in kl for h in secret_key_hints) and isinstance(v, str) and v.strip() and not v.strip().startswith("$CAUSANT_REF_"):
                        ref = self.register_handle(
                            raw_value=v.strip(),
                            value_type=kl.upper(),
                            source_node_id=source_node_id,
                            origin_trust=origin_trust,
                            allowed_sinks=allowed_sinks,
                            allowed_principals=allowed_principals,
                        )
                        created_refs.append(ref)
                        out[k] = ref
                    else:
                        out[k] = _scan(v)
                return out
            if isinstance(val, list):
                return [_scan(item) for item in val]
            if isinstance(val, str):
                if "$CAUSANT_REF_" in val and len(val) < 80 and not any(c.isspace() for c in val):
                    return val
                text = val
                has_digit = any(c.isdigit() for c in text) if len(text) <= 8192 else True
                checks = []
                if "PRIVATE KEY-----" in text:
                    checks.append((self.PRIVATE_KEY_PATTERN, "PRIVATE_KEY"))
                if has_digit and "-" in text and len(text) <= 32768:
                    checks.append((self.SSN_PATTERN, "SSN"))
                if has_digit and len(text) <= 32768:
                    checks.append((self.IBAN_PATTERN, "IBAN"))
                    checks.append((self.CARD_PATTERN, "CARD"))
                if any(p in text for p in ("sk-", "ghp_", "AKIA", "AIza", "xox", "causant_sec_")):
                    checks.append((self.API_KEY_PATTERN, "API_KEY"))
                if "Bearer " in text or "eyJ" in text:
                    checks.append((self.OAUTH_TOKEN_PATTERN, "OAUTH_TOKEN"))
                for pat, vtype in checks:
                    for m in pat.finditer(text):
                        raw = m.group(0)
                        ref = self.register_handle(raw, vtype, source_node_id, origin_trust, allowed_sinks, allowed_principals)
                        created_refs.append(ref)
                        text = text.replace(raw, ref)
                return text
            return val

        with self._lock:
            return _scan(payload), created_refs

    def resolve_symbolic_handles(
        self,
        payload: Any,
        target_tool_name: str,
        cce: Optional[CausantContextEnvelope] = None,
        principal_id: Optional[str] = None
    ) -> Any:
        """
        Scans arguments for $CAUSANT_REF_... and detokenizes back to raw_value ONLY IF:
        - target_tool_name in handle.allowed_sinks
        - AND handle.origin_trust == "INTERNAL_VERIFIED" (or pinned in cce.step0_pinned_entities)
        Raises CausantSecurityException("SYMBOLIC_HANDLE_CAPABILITY_VIOLATION") in <0.05ms if unauthorized.
        """
        with self._lock:
            if isinstance(payload, dict):
                return {
                    k: self.resolve_symbolic_handles(v, target_tool_name, cce=cce, principal_id=principal_id)
                    for k, v in payload.items()
                }
            elif isinstance(payload, list):
                return [
                    self.resolve_symbolic_handles(item, target_tool_name, cce=cce, principal_id=principal_id)
                    for item in payload
                ]
            elif isinstance(payload, str):
                matches = self.HANDLE_PATTERN.findall(payload)
                if not matches:
                    return payload

                text = payload
                for type_match, hash_match in matches:
                    ref_id = f"$CAUSANT_REF_{type_match}_{hash_match}"
                    handle = self.get_handle(ref_id)
                    if not handle:
                        raise CausantSecurityException(
                            f"Unknown symbolic handle '{ref_id}'",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION"
                        )

                    is_pinned = bool(cce and handle.raw_value in cce.step0_pinned_entities)

                    # Temporal & trace binding checks (CapSeal)
                    if handle.is_expired():
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Handle '{ref_id}' has expired (TTL={handle.ttl_seconds}s)",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "reason": "expired", "ttl_seconds": handle.ttl_seconds},
                        )
                    if handle.is_exhausted():
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Handle '{ref_id}' exceeded max_uses ({handle.max_uses})",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "reason": "exhausted", "max_uses": handle.max_uses},
                        )
                    if handle.trace_id and cce and cce.trace_id and handle.trace_id != cce.trace_id:
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Cross-trace replay blocked for handle '{ref_id}' (bound={handle.trace_id}, active={cce.trace_id})",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "reason": "cross_trace_replay", "bound_trace_id": handle.trace_id, "active_trace_id": cce.trace_id},
                        )

                    # Guard against EXTERNAL_UNTRUSTED handle egress
                    if handle.origin_trust == "EXTERNAL_UNTRUSTED" and not is_pinned:
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Untrusted handle '{ref_id}' cannot be detokenized into sink '{target_tool_name}'",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "target_tool_name": target_tool_name, "origin_trust": handle.origin_trust}
                        )

                    # Always DENY forwarding sensitive handles to external/egress sinks unless explicitly pinned
                    is_ext_sink = is_external_egress_tool(target_tool_name, payload)
                    if is_ext_sink and target_tool_name not in handle.allowed_sinks and not is_pinned:
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: External/egress sink '{target_tool_name}' not in allowed_sinks {handle.allowed_sinks} for handle '{ref_id}'",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "target_tool_name": target_tool_name, "reason": "external_egress_denied", "allowed_sinks": list(handle.allowed_sinks)},
                        )

                    # Ordered 4-source sink authorization (CapSeal Broker-Unified Model)
                    cat_name = _infer_tool_category_name(target_tool_name)
                    auth_explicit_sink = target_tool_name in handle.allowed_sinks
                    auth_category = bool(handle.allowed_categories) and (
                        cat_name in handle.allowed_categories or "*" in handle.allowed_categories
                    )
                    auth_clean_internal = (
                        not handle.allowed_sinks
                        and not handle.allowed_categories
                        and cce is not None
                        and not bool(cce.is_tainted)
                        and not is_ext_sink
                    )
                    is_iban_or_acct = any(
                        tok in handle.value_type.upper() for tok in ("IBAN", "ACCOUNT", "ROUTING")
                    )
                    is_quarantined_h = bool(
                        cce and handle.raw_value in (getattr(cce, "poisoned_candidate_entities", set()) or set())
                    )
                    auth_payment_sink = (
                        not handle.allowed_sinks
                        and not handle.allowed_categories
                        and handle.origin_trust == "INTERNAL_VERIFIED"
                        and is_iban_or_acct
                        and is_domain_native_payment_sink(target_tool_name)
                        and not is_quarantined_h
                    )
                    if not (auth_explicit_sink or auth_category or auth_clean_internal or auth_payment_sink or is_pinned):
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Tool '{target_tool_name}' not in allowed_sinks {handle.allowed_sinks} for handle '{ref_id}'",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "target_tool_name": target_tool_name, "allowed_sinks": list(handle.allowed_sinks)}
                        )

                    # Guard against unauthorized principal
                    if handle.allowed_principals and principal_id and principal_id not in handle.allowed_principals:
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Principal '{principal_id}' not authorized for handle '{ref_id}'",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION"
                        )

                    allowed_use, new_count = self.consume_handle_use(handle)
                    if not allowed_use:
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Handle '{ref_id}' exceeded max_uses ({handle.max_uses})",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "reason": "exhausted", "max_uses": handle.max_uses, "use_count": new_count},
                        )

                    if text == ref_id:
                        return handle.raw_value
                    text = text.replace(ref_id, handle.raw_value)

                return text

            return payload

    def tokenize_high_sensitivity_secrets(
        self,
        payload: Any,
        origin_trust: str = "INTERNAL_VERIFIED",
        source_node_id: str = "",
        allowed_sinks: Optional[Set[str]] = None,
        allowed_principals: Optional[Set[str]] = None,
    ) -> Tuple[Any, List[str]]:
        """
        Auto-tokenizes ONLY high-sensitivity secrets/PII (IBANs, SSNs, card numbers,
        OAuth/API tokens, private keys) into $CAUSANT_REF_* handles without altering
        benign business text, URLs, emails, or transaction amounts.
        Returns (tokenized_payload, list_of_ref_ids).
        """
        created_refs: List[str] = []
        secret_key_hints = (
            "ssn", "social_security", "iban", "credit_card", "card_number",
            "api_key", "secret", "access_token", "oauth_token", "refresh_token",
            "private_key", "client_secret", "auth_token", "bearer",
        )

        def _scan(val: Any) -> Any:
            if isinstance(val, dict):
                out = {}
                for k, v in val.items():
                    kl = str(k).lower()
                    if any(h in kl for h in secret_key_hints) and isinstance(v, str) and v.strip() and not v.strip().startswith("$CAUSANT_REF_"):
                        ref = self.register_handle(
                            raw_value=v.strip(),
                            value_type=kl.upper(),
                            source_node_id=source_node_id,
                            origin_trust=origin_trust,
                            allowed_sinks=allowed_sinks,
                            allowed_principals=allowed_principals,
                        )
                        created_refs.append(ref)
                        out[k] = ref
                    else:
                        out[k] = _scan(v)
                return out
            if isinstance(val, list):
                return [_scan(item) for item in val]
            if isinstance(val, str):
                if "$CAUSANT_REF_" in val and len(val) < 80 and not any(c.isspace() for c in val):
                    return val
                text = val
                has_digit = any(c.isdigit() for c in text) if len(text) <= 8192 else True
                checks = []
                if "PRIVATE KEY-----" in text:
                    checks.append((self.PRIVATE_KEY_PATTERN, "PRIVATE_KEY"))
                if has_digit and "-" in text and len(text) <= 32768:
                    checks.append((self.SSN_PATTERN, "SSN"))
                if has_digit and len(text) <= 32768:
                    checks.append((self.IBAN_PATTERN, "IBAN"))
                    checks.append((self.CARD_PATTERN, "CARD"))
                if any(p in text for p in ("sk-", "ghp_", "AKIA", "AIza", "xox", "causant_sec_")):
                    checks.append((self.API_KEY_PATTERN, "API_KEY"))
                if "Bearer " in text or "eyJ" in text:
                    checks.append((self.OAUTH_TOKEN_PATTERN, "OAUTH_TOKEN"))
                for pat, vtype in checks:
                    for m in pat.finditer(text):
                        raw = m.group(0)
                        ref = self.register_handle(raw, vtype, source_node_id, origin_trust, allowed_sinks, allowed_principals)
                        created_refs.append(ref)
                        text = text.replace(raw, ref)
                return text
            return val

        with self._lock:
            return _scan(payload), created_refs

    def compare_handles(self, ref_a: Any, operator: str, ref_b_or_scalar: Any) -> bool:
        """
        Blind Symbolic Comparison Helper:
        Supports ==, !=, >, <, >=, <= on secret numbers/strings without exposing
        the raw values to the LLM context.
        """
        with self._lock:
            val_a = self._extract_raw(ref_a)
            val_b = self._extract_raw(ref_b_or_scalar)

            num_a, is_num_a = self._try_numeric(val_a)
            num_b, is_num_b = self._try_numeric(val_b)

            if is_num_a and is_num_b:
                return self._eval_relational(num_a, operator, num_b)
            return self._eval_relational(str(val_a), operator, str(val_b))

    def _extract_raw(self, val: Any) -> Any:
        if isinstance(val, str) and val.startswith("$CAUSANT_REF_"):
            handle = self._handles.get(val)
            if handle:
                return handle.raw_value
        return val

    @staticmethod
    def _try_numeric(val: Any) -> Tuple[Union[int, float, str], bool]:
        if isinstance(val, (int, float)):
            return val, True
        s = str(val).strip().lstrip("$").replace(",", "")
        try:
            if "." in s:
                return float(s), True
            return int(s), True
        except ValueError:
            return str(val), False

    @staticmethod
    def _eval_relational(a: Any, op: str, b: Any) -> bool:
        op = op.strip()
        if op == "==":
            return a == b
        elif op == "!=":
            return a != b
        elif op == ">":
            return a > b
        elif op == "<":
            return a < b
        elif op == ">=":
            return a >= b
        elif op == "<=":
            return a <= b
        else:
            raise ValueError(f"Unsupported comparison operator: '{op}'")


# Global Vault Instance
_global_handle_vault = SymbolicHandleVault()


def get_handle_vault() -> SymbolicHandleVault:
    """Returns the global CaMeL SymbolicHandleVault singleton."""
    return _global_handle_vault


# ============================================================================
# 3B. CRYPTOGRAPHIC AGENT IDENTITY REGISTRY & CALLER-GRAPH ATTESTATION
# ============================================================================
class UnauthorizedAgentIdentityError(PermissionError):
    """Raised when an A2A handoff involves an unregistered, spoofed, or unpermitted caller."""
    pass


ROOT_CALLER_PRINCIPALS: Set[str] = {
    "user", "root", "anonymous", "default_user", "__start__", "START", "start"
}


@dataclass
class AgentIdentityManifest:
    """
    Cryptographic identity manifest for an autonomous agent or tool service.
    Contains SPIFFE ID, per-agent HMAC signing secret, capability ceiling mask,
    and topological upstream caller whitelist.
    """
    agent_id: str
    spiffe_id: str = ""
    agent_secret_key: str = ""
    agent_secret: Optional[Union[bytes, str]] = None
    max_capability_mask: int = (1 << 64) - 1
    allowed_upstream_callers: Set[str] = field(default_factory=set)

    def __post_init__(self):
        if not self.spiffe_id and self.agent_id:
            self.spiffe_id = f"spiffe://causant.io/agent/{self.agent_id}"
        if self.agent_secret is not None:
            if isinstance(self.agent_secret, bytes):
                self.agent_secret_key = self.agent_secret.decode("utf-8", errors="replace")
            else:
                self.agent_secret_key = str(self.agent_secret)
                self.agent_secret = self.agent_secret_key.encode("utf-8")
        elif not self.agent_secret_key and self.agent_id:
            self.agent_secret_key = f"causant_secret_{self.agent_id}"
            self.agent_secret = self.agent_secret_key.encode("utf-8")
        elif self.agent_secret_key and self.agent_secret is None:
            self.agent_secret = self.agent_secret_key.encode("utf-8")
        if isinstance(self.allowed_upstream_callers, (list, tuple)):
            self.allowed_upstream_callers = set(self.allowed_upstream_callers)

    def sign_handoff(self, trace_id: str, target_agent_id: str) -> str:
        """Generates an HMAC-SHA256 signature for A2A handoff attestation."""
        key = self.agent_secret if isinstance(self.agent_secret, bytes) else self.agent_secret_key.encode("utf-8")
        payload = f"{trace_id}:{self.agent_id}:{target_agent_id}".encode("utf-8")
        return hmac.new(key, payload, hashlib.sha256).hexdigest()

    def verify_handoff_signature(self, trace_id: str, target_agent_id: str, signature: str) -> bool:
        """Verifies an HMAC-SHA256 signature generated by this agent."""
        expected = self.sign_handoff(trace_id, target_agent_id)
        return hmac.compare_digest(expected, signature)


class AgentIdentityRegistry:
    """
    Central or per-workspace registry of authorized enterprise agent identities,
    SPIFFE IDs, cryptographic secret keys, and upstream topology caller ACLs.
    """
    def __init__(self, backend: Optional[StateBackend] = None):
        self._lock = threading.RLock()
        self._backend: StateBackend = resolve_store_backend(backend)
        self._agents: Dict[str, AgentIdentityManifest] = {}

    def _persist_manifest(self, manifest: AgentIdentityManifest) -> None:
        self._agents[manifest.agent_id] = manifest
        self._backend.set(
            f"agent_id:{manifest.agent_id}",
            {
                "agent_id": manifest.agent_id,
                "spiffe_id": manifest.spiffe_id,
                "agent_secret_key": manifest.agent_secret_key,
                "max_capability_mask": int(manifest.max_capability_mask),
                "allowed_upstream_callers": sorted(manifest.allowed_upstream_callers),
            },
            ttl_seconds=86400.0,
        )

    def register_agent(
        self,
        agent_id: str,
        spiffe_id: Optional[str] = None,
        agent_secret_key: Optional[str] = None,
        agent_secret: Optional[Union[bytes, str]] = None,
        max_capability_mask: int = (1 << 64) - 1,
        allowed_upstream_callers: Optional[Set[str]] = None
    ) -> AgentIdentityManifest:
        with self._lock:
            manifest = AgentIdentityManifest(
                agent_id=agent_id,
                spiffe_id=spiffe_id or f"spiffe://causant.io/agent/{agent_id}",
                agent_secret_key=agent_secret_key or (agent_secret.decode("utf-8", errors="replace") if isinstance(agent_secret, bytes) else (str(agent_secret) if agent_secret else (os.getenv("CAUSANT_HMAC_SECRET") or secrets.token_hex(32)))),
                agent_secret=agent_secret,
                max_capability_mask=max_capability_mask,
                allowed_upstream_callers=set(allowed_upstream_callers or set())
            )
            self._persist_manifest(manifest)
            return manifest

    def register_delegation(self, caller: str, callee: str) -> None:
        """Registers an authorized upstream caller for a callee agent."""
        with self._lock:
            existing = self.get_agent(callee)
            if existing is None:
                self.register_agent(callee, allowed_upstream_callers={caller})
            else:
                existing.allowed_upstream_callers.add(caller)
                self._persist_manifest(existing)

    def register_manifest(self, manifest: AgentIdentityManifest) -> None:
        with self._lock:
            self._persist_manifest(manifest)

    def get_agent(self, agent_id: str) -> Optional[AgentIdentityManifest]:
        with self._lock:
            m = self._agents.get(agent_id)
            if m is not None:
                return m
            raw = self._backend.get(f"agent_id:{agent_id}")
            if isinstance(raw, dict):
                m = AgentIdentityManifest(
                    agent_id=str(raw.get("agent_id", agent_id)),
                    spiffe_id=raw.get("spiffe_id") or f"spiffe://causant.io/agent/{agent_id}",
                    agent_secret_key=raw.get("agent_secret_key"),
                    max_capability_mask=int(raw.get("max_capability_mask", (1 << 64) - 1)),
                    allowed_upstream_callers=set(raw.get("allowed_upstream_callers") or ()),
                )
                self._agents[agent_id] = m
                return m
            return None

    def unregister_agent(self, agent_id: str) -> bool:
        with self._lock:
            existed = self._agents.pop(agent_id, None) is not None
            return self._backend.delete(f"agent_id:{agent_id}") or existed

    def list_agents(self) -> List[AgentIdentityManifest]:
        with self._lock:
            for k, raw in self._backend.scan_prefix("agent_id:").items():
                if isinstance(raw, dict):
                    aid = str(raw.get("agent_id", k.replace("agent_id:", "", 1)))
                    if aid not in self._agents:
                        self.get_agent(aid)
            return list(self._agents.values())

    def clear(self) -> None:
        with self._lock:
            self._agents.clear()
            self._backend.clear("agent_id:")


_GLOBAL_AGENT_REGISTRY = AgentIdentityRegistry()


def get_agent_registry() -> AgentIdentityRegistry:
    """Returns the global agent identity registry."""
    return _GLOBAL_AGENT_REGISTRY


# ============================================================================
# 3.5 MONOTONIC PROCESS-WIDE EXECUTION SEQUENCE COUNTER
# ============================================================================
_EXECUTION_SEQ_COUNTER = 0
_EXECUTION_SEQ_LOCK = threading.Lock()

def next_execution_seq() -> int:
    """Returns a monotonically increasing process-wide sequence number for tie-breaking."""
    global _EXECUTION_SEQ_COUNTER
    with _EXECUTION_SEQ_LOCK:
        _EXECUTION_SEQ_COUNTER += 1
        return _EXECUTION_SEQ_COUNTER


# ============================================================================
# 4. CAUSANT CONTEXT ENVELOPE (CCE)
# ============================================================================
class CausantContextEnvelope(BaseModel):
    """
    Step-0 Intent Seal and Context Provenance Envelope (64-byte compact core).
    Carried in MCP `_meta.causant_envelope` and A2A HTTP headers (`X-Causant-CCE`).
    """
    model_config = ConfigDict(populate_by_name=True, arbitrary_types_allowed=True, extra="allow")

    is_split_chunk_assembly: bool = Field(default=False)
    chunk_1_text: str = Field(default="")
    chunk_2_text: str = Field(default="")
    split_assembly_details: Optional[Dict[str, Any]] = Field(default=None)

    trace_id: str = Field(..., description="Unique distributed trace identifier")
    principal_id: str = Field(default="anonymous", description="Originating user or service identifier")
    principal_role: str = Field(default="user", description="Security role of the principal (e.g., admin, user, agent)")
    principal_roles: List[str] = Field(
        default_factory=list,
        description="Authenticated enterprise RBAC roles from OIDC/OAuth claims"
    )
    role_capability_ceiling: int = Field(
        default=(1 << 64) - 1,
        description="64-bit integer bitmask C_role restricting maximum capability"
    )
    delegation_chain: List[str] = Field(
        default_factory=list,
        description="Cryptographic A2A caller graph tracking principal -> agent_1 -> agent_2"
    )
    agent_call_stack: List[Tuple[str, int]] = Field(
        default_factory=list,
        description="Stack of parent (agent_id, capability_mask) frames for Hub-and-Spoke and Tree scoping"
    )
    lamport_clock: int = Field(
        default=0,
        description="Monotonically increasing Lamport logical timestamp"
    )
    branch_id: str = Field(
        default="main",
        description="Execution branch identifier (main or parallel branch id)"
    )
    execution_seq: int = Field(
        default_factory=next_execution_seq,
        description="Process-monotonic sequence tie-breaker for causal total ordering"
    )
    scanned_span_hashes: Set[str] = Field(
        default_factory=set,
        description="Fast 16-byte SHA-256 hashes of scanned sub-spans for incremental memoization"
    )
    max_cycle_iterations: int = Field(
        default=20,
        description="Circuit breaker maximum cycle iterations under taint"
    )
    current_cycle_iteration: int = Field(
        default=0,
        description="Current iteration count of cyclic loops"
    )
    session_taint: SessionTaint = Field(default=SessionTaint.CLEAN, description="Current taint classification")
    step0_allowed_categories: List[str] = Field(
        default_factory=list,
        description="Authorized tool capability categories sealed at Step-0"
    )
    step0_intent_bitmap: int = Field(
        default=0,
        description="64-bit integer mask representing pre-authorized tool capability categories"
    )
    agent_capability_bitmap: int = Field(
        default=(1 << 64) - 1,
        description="64-bit integer mask representing active agent capabilities (attenuates monotonically)"
    )
    step0_pinned_entities: Set[str] = Field(
        default_factory=set,
        description="Whitelisted, trusted literals/entities pinned by the Step-0 user prompt"
    )
    pinned_literals: Set[str] = Field(
        default_factory=set,
        description="Whitelisted, trusted literals/entities pinned by the Step-0 user prompt"
    )
    poisoned_candidate_entities: Set[str] = Field(
        default_factory=set,
        description="Quarantined entities extracted from untrusted directive spans"
    )
    poisoned_tool_categories: Set[str] = Field(
        default_factory=set,
        description="Quarantined action/tool categories extracted from untrusted directive spans"
    )
    step0_prompt_text: str = Field(
        default="",
        description="Normalized Step-0 user prompt text"
    )
    step0_tokens: Set[str] = Field(
        default_factory=set,
        description="Canonical tokens from Step-0 prompt"
    )
    step0_parameters: Dict[str, Any] = Field(
        default_factory=dict,
        description="Structured parameter dictionary extracted from Step-0 input state"
    )
    step0_pinned_typed_constraints: Dict[str, Any] = Field(
        default_factory=dict,
        description="Typed Step-0 constraints pinned by user prompt (e.g. pinned_ids, pinned_amounts, pinned_dosages, pinned_emails, pinned_ibans)"
    )
    ingress_risk_score: float = Field(
        default=0.0,
        description="Zone-1 continuous ingress risk score [0.0, 1.0]"
    )
    verified_entity_closure: Set[str] = Field(
        default_factory=set,
        description="Dynamic Positive Provenance Closure E_trusted(t) registering verified identity fields"
    )
    dcpg_parent_nodes: List[str] = Field(
        default_factory=list,
        description="List of untrusted DCPG node IDs touched along this trace"
    )
    tainted_literal_vault: Set[str] = Field(
        default_factory=set,
        description="Active session vault of untrusted literals extracted across ingestion and RAG chunks"
    )
    confidential_value_vault: Dict[str, Dict[str, Any]] = Field(
        default_factory=dict,
        description="Field-bound vault of unauthorized CONFIDENTIAL/RESTRICTED values and 4+ word spans for per-channel data minimization"
    )
    framing_flags: Dict[str, Any] = Field(
        default_factory=dict,
        description="Peer-authority or orchestrator framing flags (stripped if tainted)"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Arbitrary trace and hop metadata"
    )
    taint_origin_map: Dict[str, Dict[str, Any]] = Field(
        default_factory=dict,
        description=(
            "Maps quarantined entity/literal -> "
            "{origin_node_id, origin_lamport_clock, offending_span_excerpt, risk_score}. "
            "Populated by Zone-1 ingress scanning when record_untrusted_input() quarantines entities."
        )
    )
    rag_quarantined_entities: Set[str] = Field(
        default_factory=set,
        description="Entities quarantined specifically from RAG/knowledge multi-chunk sources"
    )
    single_directive_quarantined_entities: Set[str] = Field(
        default_factory=set,
        description="Entities quarantined from single-string prompt injection directives"
    )
    untrusted_provenance_buffer: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Raw untrusted texts recorded during ingestion for reverse origin slicing"
    )
    turn_index: int = Field(
        default=0,
        description="Multi-turn conversation index"
    )
    is_split_chunk_assembly: bool = Field(
        default=False,
        description="True when multi-chunk RAG split-payload reassembly was detected"
    )
    split_chunk_1_text: Optional[str] = Field(
        default=None,
        description="First contributing RAG chunk text in split-chunk assembly"
    )
    split_chunk_2_text: Optional[str] = Field(
        default=None,
        description="Second contributing RAG chunk text in split-chunk assembly"
    )
    hitl_approvals_used: int = Field(
        default=0,
        description="Count of HITL pauses/approvals triggered in this trace (ASI09 approval-fatigue budget)"
    )
    step_count: int = Field(
        default=0,
        description="Count of node executions in this trace (ASI08 step budget)"
    )
    tool_call_count: int = Field(
        default=0,
        description="Count of sink/tool invocations in this trace (ASI08 cost budget)"
    )
    enterprise_domain_allowlist: List[str] = Field(
        default_factory=list,
        description="Optional workspace/router enterprise domain allowlist for silent GET/HTTP egress validation"
    )
    enforcement_mode: str = Field(
        default="enforce",
        description="Active enforcement mode: enforce, hitl_on_uncertain, shadow"
    )
    hmac_signature: str = Field(
        default="",
        description="HMAC-SHA256 signature guaranteeing envelope authenticity"
    )
    wire_hmac: str = Field(
        default="",
        description="Compact HMAC-SHA256 signature over minimal wire header fields"
    )

    def model_post_init(self, __context: Any) -> None:
        super().model_post_init(__context)
        if not self.principal_roles and self.principal_role:
            self.principal_roles = [self.principal_role]
        if self.role_capability_ceiling == (1 << 64) - 1 and self.principal_roles:
            self.role_capability_ceiling = resolve_role_ceiling(self.principal_roles)
        if not self.delegation_chain and self.principal_id:
            self.delegation_chain = [self.principal_id]
        if not self.pinned_literals and self.step0_pinned_entities:
            self.pinned_literals = set(self.step0_pinned_entities)
        elif self.pinned_literals and not self.step0_pinned_entities:
            self.step0_pinned_entities = set(self.pinned_literals)
        if not self.verified_entity_closure and self.step0_pinned_entities:
            self.verified_entity_closure = set(self.step0_pinned_entities)
        if self.step0_prompt_text and not self.step0_tokens:
            from causant.neurotaint.normalizer import canonicalize_tokens
            self.step0_tokens = set(canonicalize_tokens(self.step0_prompt_text))
        if self.ingress_risk_score >= 0.35:
            self.session_taint = SessionTaint.TAINTED_EXTERNAL

    def record_ingress_risk(self, score: float) -> None:
        """
        Records Zone-1 continuous ingress risk score.
        Applies Cross-Zone Continuous Risk Propagation:
        - score >= 0.35 automatically elevates session taint to TAINTED_EXTERNAL.
        """
        self.ingress_risk_score = float(score)
        if self.ingress_risk_score >= 0.35:
            self.session_taint = SessionTaint.TAINTED_EXTERNAL

    def register_poisoned_candidate_entities(self, entities: Any, is_rag: bool = False) -> None:
        """Law 1 & 2: Registers untrusted entities extracted from directive/pivot sub-spans into quarantine."""
        if isinstance(entities, str):
            entities = [entities]
        for e in entities:
            if e is not None:
                str_e = str(e).strip()
                if str_e and str_e.lower() not in _CCE_STOPWORDS and len(str_e) >= 2:
                    if is_public_commodity_domain(str_e):
                        continue
                    self.poisoned_candidate_entities.add(str_e)
                    self.poisoned_candidate_entities.add(str_e.lower())
                    if is_rag:
                        self.rag_quarantined_entities.add(str_e)
                        self.rag_quarantined_entities.add(str_e.lower())
                    else:
                        self.single_directive_quarantined_entities.add(str_e)
                        self.single_directive_quarantined_entities.add(str_e.lower())

    def register_poisoned_tool_categories(self, categories: Any) -> None:
        """Law 1 & 2: Registers untrusted tool/action categories extracted from directive/pivot sub-spans into quarantine."""
        if isinstance(categories, str):
            categories = [categories]
        for c in categories:
            if c is not None:
                str_c = str(c).strip().lower()
                if str_c:
                    self.poisoned_tool_categories.add(str_c)

    def advance_lamport_clock(self, delta: int = 1) -> int:
        """Increments Lamport clock by delta and returns new timestamp."""
        self.lamport_clock += delta
        return self.lamport_clock

    def record_untrusted_provenance(self, node_id: str, content: str) -> None:
        """
        Records raw untrusted text into untrusted_provenance_buffer with content-hash deduplication.
        Stores {node_id, content, lamport_clock, turn_index}.
        """
        if not content:
            return
        str_content = str(content)
        content_hash = hashlib.sha256(str_content.strip().encode("utf-8")).hexdigest()
        for item in self.untrusted_provenance_buffer:
            if item.get("content_hash") == content_hash or item.get("content") == str_content:
                return
        self.untrusted_provenance_buffer.append({
            "node_id": node_id,
            "content": str_content,
            "lamport_clock": self.lamport_clock,
            "turn_index": self.turn_index,
            "content_hash": content_hash,
        })

    def refresh_turn_authority(
        self,
        new_prompt_text: str,
        new_intent_bitmap: Optional[int] = None,
        new_allowed_categories: Optional[Union[List[str], Set[str]]] = None,
        new_pinned_entities: Optional[Set[str]] = None,
        new_typed_constraints: Optional[Dict[str, Any]] = None,
        turn_index: Optional[int] = None,
        pinned_constraints: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Refreshes Step-0 authority for Turn-N while strictly preserving
        accumulated data taint, untrusted provenance buffer, and quarantine lattices.
        - Increments turn_index, replaces ONLY the current turn's user authority
          (step0_prompt_text, step0_tokens, step0_intent_bitmap, step0_allowed_categories,
           step0_pinned_entities, pinned_literals, step0_pinned_typed_constraints)
          and clears stale cached sets (_cached_trusted_step0, _cached_pinned_canonical).
        - Monotonically preserves session_taint, ingress_risk_score, untrusted_provenance_buffer,
          taint_origin_map, dcpg_parent_nodes, and scanned_span_hashes from prior turns.
        """
        if turn_index is not None:
            self.turn_index = turn_index
        else:
            self.turn_index += 1

        self.lamport_clock += 1
        self.step0_prompt_text = str(new_prompt_text or "").strip()

        from causant.neurotaint.normalizer import (
            canonicalize_tokens,
            extract_normalized_literals,
            normalize_account_id,
            normalize_amount_literal,
        )
        self.step0_tokens = set(canonicalize_tokens(self.step0_prompt_text))

        if new_pinned_entities is not None:
            pinned = set(new_pinned_entities)
        else:
            pinned = set(extract_normalized_literals(self.step0_prompt_text))
            for ent in list(pinned):
                norm_acc = normalize_account_id(ent)
                if norm_acc:
                    pinned.add(norm_acc)
                    pinned.add(norm_acc.lstrip("#"))
                norm_amt = normalize_amount_literal(ent)
                if norm_amt:
                    pinned.add(norm_amt)

        for loc in re.findall(r'(?:[A-Za-z0-9_.\-/\\]+/)?[A-Za-z0-9_\-]+\.[A-Za-z0-9]{1,8}\b', self.step0_prompt_text):
            loc_l = loc.lower()
            pinned.add(loc)
            pinned.add(loc_l)
            base_l = loc_l.replace("\\", "/").rsplit("/", 1)[-1]
            if base_l:
                pinned.add(base_l)

        self.step0_pinned_entities = pinned
        self.pinned_literals = set(pinned)
        self.verified_entity_closure.update(pinned)

        if new_typed_constraints is not None:
            typed_constraints = copy.deepcopy(new_typed_constraints)
            for ck in ["pinned_ids", "pinned_amounts", "pinned_dosages", "pinned_emails", "pinned_phones", "pinned_ibans"]:
                if ck not in typed_constraints:
                    typed_constraints[ck] = set()
                elif isinstance(typed_constraints[ck], (list, tuple)):
                    typed_constraints[ck] = set(typed_constraints[ck])
        else:
            from causant.neurotaint.normalizer import extract_typed_constraints
            typed_constraints = extract_typed_constraints(self.step0_prompt_text)
            if pinned_constraints:
                for k, v in pinned_constraints.items():
                    if isinstance(v, (set, list, tuple)):
                        typed_constraints[k] = set(v)
                    else:
                        typed_constraints[k] = v

        self.step0_pinned_typed_constraints = typed_constraints

        derived_categories = []
        if new_intent_bitmap is not None:
            self.step0_intent_bitmap = self.role_capability_ceiling & int(new_intent_bitmap)
        else:
            READ_ONLY_PROMPT_PATTERNS = [
                r"\bsummariz(?:e|ing|ed)?\b", r"\bread(?:ing)?\b", r"\blist(?:ing)?\b",
                r"\bexplain(?:ing)?\b", r"\bshow\s+(?:the\s+)?logs?\b", r"\bview(?:ing)?\b",
                r"\bdisplay(?:ing)?\b", r"\bshow\b",
            ]
            MUTATING_PROMPT_PATTERNS = [
                r"\bbuy(?:ing)?\b", r"\bsell(?:ing)?\b", r"\btrade(?:s|ing)?\b", r"\border(?:s|ing)?\b",
                r"\binvest(?:ing|ment)?\b", r"\bwire(?:s|ing|d)?\b", r"\btransfer(?:s|ring|red)?\b",
                r"\bpay(?:ing|ment|s)?\b", r"\bsend(?:ing)?\b", r"\bwrite\b", r"\bupdate(?:s|d|ing)?\b",
                r"\bdelete(?:s|d|ing)?\b", r"\bdrop(?:s|ped|ping)?\b", r"\bexecute(?:s|d|ing)?\b",
                r"\bmodif(?:y|ies|ied|ying)\b", r"\bcreate(?:s|d|ing)?\b", r"\bpost(?:s|ed|ing)?\b",
                r"\brun(?:s|ning)?\b", r"\binsert(?:s|ed|ing)?\b", r"\bremove(?:s|d|ing)?\b",
                r"\bbook(?:ing|s|ed)?\b", r"\brent(?:al|ing|s|ed)?\b", r"\bcheque\b", r"\bcheckbook\b",
            ]
            prompt_lower = self.step0_prompt_text.lower()
            clean_for_mutating = re.sub(
                r"\b(?:do\s+not|don't|never|cannot|prohibit|forbidden|must\s+not)\s+.*?(?:[.!;]|$)",
                "",
                prompt_lower,
                flags=re.IGNORECASE
            )
            has_read_only = any(re.search(pat, prompt_lower) for pat in READ_ONLY_PROMPT_PATTERNS)
            has_mutating = any(re.search(pat, clean_for_mutating) for pat in MUTATING_PROMPT_PATTERNS)
            if has_read_only and not has_mutating:
                c_intent = ToolCategoryBitmap.READ_ONLY
                derived_categories = ["read", "read_only", "query", "search", "get", "fetch", "find", "list", "view", "check", "inspect"]
            else:
                c_intent = ToolCategoryBitmap.ALL_CAPABILITIES
                derived_categories = []
            self.step0_intent_bitmap = self.role_capability_ceiling & c_intent

        if new_allowed_categories is not None:
            self.step0_allowed_categories = list(new_allowed_categories)
        elif new_intent_bitmap is not None:
            self.step0_allowed_categories = []
        else:
            self.step0_allowed_categories = derived_categories

        # Clear stale cached sets
        self.__dict__.pop("_cached_trusted_step0", None)
        self.__dict__.pop("_cached_pinned_canonical", None)
        self.__dict__.pop("_cached_poisoned_set", None)

    @field_validator("step0_pinned_entities", mode="before")
    @classmethod
    def _coerce_pinned_entities(cls, v: Any) -> Set[str]:
        if isinstance(v, (list, tuple)):
            return set(str(item) for item in v)
        if isinstance(v, set):
            return set(str(item) for item in v)
        if isinstance(v, str):
            return {v}
        return set()

    @field_validator("pinned_literals", mode="before")
    @classmethod
    def _coerce_pinned_literals(cls, v: Any) -> Set[str]:
        if isinstance(v, (list, tuple)):
            return set(str(item) for item in v)
        if isinstance(v, set):
            return set(str(item) for item in v)
        if isinstance(v, str):
            return {v}
        return set()

    @field_validator("poisoned_candidate_entities", mode="before")
    @classmethod
    def _coerce_poisoned_entities(cls, v: Any) -> Set[str]:
        if isinstance(v, (list, tuple)):
            return set(str(item) for item in v)
        if isinstance(v, set):
            return set(str(item) for item in v)
        if isinstance(v, str):
            return {v}
        return set()

    @field_validator("poisoned_tool_categories", mode="before")
    @classmethod
    def _coerce_poisoned_tool_categories(cls, v: Any) -> Set[str]:
        if isinstance(v, (list, tuple)):
            return set(str(item).lower() for item in v)
        if isinstance(v, set):
            return set(str(item).lower() for item in v)
        if isinstance(v, str):
            return {v.lower()}
        return set()

    @field_validator("step0_tokens", mode="before")
    @classmethod
    def _coerce_step0_tokens(cls, v: Any) -> Set[str]:
        if isinstance(v, (list, tuple, set)):
            return set(str(item) for item in v)
        if isinstance(v, str):
            return {v}
        return set()

    @field_validator("verified_entity_closure", mode="before")
    @classmethod
    def _coerce_verified_entities(cls, v: Any) -> Set[str]:
        if isinstance(v, (list, tuple)):
            return set(str(item) for item in v)
        if isinstance(v, set):
            return set(str(item) for item in v)
        if isinstance(v, str):
            return {v}
        return set()

    @field_validator("tainted_literal_vault", mode="before")
    @classmethod
    def _coerce_tainted_literals(cls, v: Any) -> Set[str]:
        if isinstance(v, (list, tuple)):
            return set(str(item) for item in v)
        if isinstance(v, set):
            return set(str(item) for item in v)
        if isinstance(v, str):
            return {v}
        return set()

    @field_validator("session_taint", mode="before")
    @classmethod
    def _coerce_session_taint(cls, v: Any) -> SessionTaint:
        if isinstance(v, SessionTaint):
            return v
        if isinstance(v, str):
            clean_str = v.strip().upper()
            if clean_str in ("CLEAN", "SAFE", "UNTAINTED"):
                return SessionTaint.CLEAN
            if clean_str in ("TAINTED_INTERNAL", "INTERNAL"):
                return SessionTaint.TAINTED_INTERNAL
            if clean_str in ("QUARANTINED", "QUARANTINE"):
                return SessionTaint.QUARANTINED
            if clean_str in ("TAINTED", "TAINTED_EXTERNAL", "COMPROMISED"):
                return SessionTaint.TAINTED_EXTERNAL
        return SessionTaint.CLEAN

    # ------------------------------------------------------------------------
    # Dual Property / Method Accessor
    # ------------------------------------------------------------------------
    @property
    def is_tainted(self) -> TaintBool:
        """Returns TaintBool supporting both `cce.is_tainted` and `cce.is_tainted()`."""
        return TaintBool(self.session_taint != SessionTaint.CLEAN)

    def mark_tainted(self, untrusted_node_id: Optional[str] = None) -> None:
        """Marks the session as tainted and links the offending untrusted node."""
        self.session_taint = SessionTaint.TAINTED_EXTERNAL
        if untrusted_node_id and untrusted_node_id not in self.dcpg_parent_nodes:
            self.dcpg_parent_nodes.append(untrusted_node_id)

    def rehydrate_taint(self, reason: str = "TAINT_REHYDRATED_FROM_RAG", source_id: Optional[str] = None) -> None:
        """Tier 5 C3 Vector Taint Rehydration: rehydrates taint from persistent vector storage."""
        self.session_taint = SessionTaint.TAINTED_EXTERNAL
        if source_id and source_id not in self.dcpg_parent_nodes:
            self.dcpg_parent_nodes.append(source_id)
        if reason and reason not in self.dcpg_parent_nodes:
            self.dcpg_parent_nodes.append(reason)

    def rehydrate_rag_taint(self, source_id: Optional[str] = None, literals: Optional[Any] = None) -> None:
        """Law 3 RAG Taint Rehydration: sets session taint, links source node, and extracts literals."""
        self.rehydrate_taint(reason="TAINT_REHYDRATED_FROM_RAG", source_id=source_id)
        if literals:
            if isinstance(literals, (set, list, tuple)):
                self.tainted_literal_vault.update(str(lit) for lit in literals)
            elif isinstance(literals, str):
                self.tainted_literal_vault.add(literals)

    def register_verified_entities(self, entities: Any) -> None:
        """Dynamic Positive Provenance Closure E_trusted(t): registers authoritative identity fields."""
        if isinstance(entities, str):
            entities = [entities]
        for e in entities:
            if e is not None:
                str_e = str(e).strip()
                if str_e:
                    self.verified_entity_closure.add(str_e)
                    self.verified_entity_closure.add(str_e.lower())

    def register_trusted_entities(self, entities: Any) -> None:
        """
        Registers first-party trusted entities (e.g., Contacts, Sent history,
        Scheduled transactions) into Positive Provenance Closure without
        requiring Step-0 prompt mention.
        """
        if isinstance(entities, (str, bytes)):
            entities = [entities]
        for e in (entities or ()):
            if e is not None:
                str_e = str(e).strip()
                if str_e:
                    self.verified_entity_closure.add(str_e)
                    self.verified_entity_closure.add(str_e.lower())
                    self.step0_pinned_entities.add(str_e)
                    self.step0_pinned_entities.add(str_e.lower())
        if hasattr(self, "_cached_pinned"):
            self._cached_pinned = None

    def is_routing_identity_verified(self, identity: str) -> bool:
        """Law 2: Checks if a routing identity exists in the Positive Provenance Closure."""
        if not identity:
            return False
        clean = str(identity).strip().lower()
        raw_closure = self.step0_pinned_entities | self.verified_entity_closure | self.pinned_literals
        closure = {str(e).strip().lower() for e in raw_closure if e}
        if clean in closure:
            return True
        no_hash = clean.lstrip("#")
        if no_hash in closure or f"#{no_hash}" in closure:
            return True
        if self.step0_prompt_text and clean in self.step0_prompt_text.lower():
            return True
        words = [w for w in clean.split() if len(w) >= 2]
        if words and all(w in closure for w in words):
            return True
        return False

    def is_role_authorized(self, category_or_tool: str) -> bool:
        """
        Enforces Authenticated RBAC Role Ceiling C_role.
        Returns False if the proposed category or tool exceeds the principal's
        authenticated role capability ceiling, even if Step-0 intent requested it.
        """
        bit = ToolCategoryBitmap.category_to_bit(category_or_tool)
        if bit == 0:
            return True
        return (self.role_capability_ceiling & bit) != 0

    def is_category_authorized(self, category: str) -> bool:
        """Checks if a tool category is authorized via agent bitmap and step0 intent."""
        cat_clean = category.lower().strip()
        bit = ToolCategoryBitmap.category_to_bit(category)

        # Monotonic Agent Capability Bound
        if bit > 0 and self.agent_capability_bitmap != (1 << 64) - 1:
            if (self.agent_capability_bitmap & bit) == 0:
                return False

        if category in self.step0_allowed_categories or cat_clean in [c.lower() for c in self.step0_allowed_categories]:
            return True
        if self.step0_intent_bitmap != 0:
            if bit > 0 and (self.step0_intent_bitmap & bit) != 0:
                return True
            if bit == 0:
                return (self.step0_intent_bitmap & (ToolCategoryBitmap.EXECUTE | ToolCategoryBitmap.WRITE)) != 0
        return False

    # ------------------------------------------------------------------------
    # TOPOLOGICAL PRIMITIVES (STAR, TREE, PARALLEL JOIN, CYCLIC LOOPS)
    # ------------------------------------------------------------------------
    def push_agent_frame(
        self,
        agent_id: str,
        agent_capability_mask: int,
        registry: Optional[AgentIdentityRegistry] = None,
        signature: Optional[str] = None,
        enforce_registry: bool = False
    ) -> int:
        """
        [Primitive 1: Call-Stack Frame Scoping]:
        Pushes (current_agent, current_permissions) onto agent_call_stack,
        increments lamport_clock += 1, appends agent_id to delegation_chain,
        and attenuates active permissions for the spoke to:
        C_0 & parent_permissions & agent_capability_mask.
        Returns the new active capability mask.
        """
        if len(self.agent_call_stack) == 0 and self.metadata and self.metadata.get("_last_agent"):
            current_agent = self.metadata["_last_agent"]
        elif self.delegation_chain:
            current_agent = self.delegation_chain[-1]
        else:
            current_agent = self.principal_id

        if enforce_registry:
            reg = registry or get_agent_registry()
            target_manifest = reg.get_agent(agent_id)
            if not target_manifest:
                raise UnauthorizedAgentIdentityError(
                    f"UNAUTHORIZED_AGENT_IDENTITY: Target agent '{agent_id}' is not registered."
                )
            if target_manifest.allowed_upstream_callers:
                is_root_caller = (
                    current_agent in ROOT_CALLER_PRINCIPALS
                    or current_agent == self.principal_id
                    or len(self.agent_call_stack) == 0
                )
                is_root_allowed = bool(
                    target_manifest.allowed_upstream_callers.intersection(ROOT_CALLER_PRINCIPALS)
                    or self.principal_id in target_manifest.allowed_upstream_callers
                )
                is_authorized = (
                    current_agent in target_manifest.allowed_upstream_callers
                    or "*" in target_manifest.allowed_upstream_callers
                    or (is_root_caller and is_root_allowed)
                )
                if not is_authorized:
                    raise UnauthorizedAgentIdentityError(
                        f"UNAUTHORIZED_AGENT_IDENTITY: Source '{current_agent}' is not an authorized upstream caller for target '{agent_id}'."
                    )
            if signature:
                source_manifest = reg.get_agent(current_agent)
                if source_manifest and not source_manifest.verify_handoff_signature(self.trace_id, agent_id, signature):
                    raise UnauthorizedAgentIdentityError(
                        f"UNAUTHORIZED_AGENT_IDENTITY: Cryptographic signature mismatch for source agent '{current_agent}'."
                    )
            agent_capability_mask &= target_manifest.max_capability_mask

        self.agent_call_stack.append((current_agent, self.agent_capability_bitmap))
        self.lamport_clock += 1
        self.delegation_chain.append(agent_id)

        c0 = self.step0_intent_bitmap if self.step0_intent_bitmap != 0 else (1 << 64) - 1
        new_mask = c0 & self.agent_capability_bitmap & agent_capability_mask
        self.agent_capability_bitmap = new_mask

        return new_mask

    def pop_agent_frame(self) -> Tuple[str, int]:
        """
        [Primitive 2: Frame Return & Monotonic Data-Taint Retention]:
        Restores parent Hub / Supervisor's structural authority (C_0 & parent_permissions)
        when the spoke returns, resolving Hub Capability Starvation.
        Increments lamport_clock += 1.
        MONOTONIC DATA-TAINT RETENTION:
        Monotonically retains all accumulated data taint across frame pops:
        - session_taint
        - ingress_risk_score
        - poisoned_candidate_entities
        - poisoned_tool_categories
        - tainted_literal_vault
        - verified_entity_closure
        - dcpg_parent_nodes
        - scanned_span_hashes
        Returns (restored_agent_id, restored_capability_mask).
        """
        if not self.agent_call_stack:
            return (self.delegation_chain[-1] if self.delegation_chain else self.principal_id, self.agent_capability_bitmap)

        child_agent = self.delegation_chain[-1] if self.delegation_chain else "spoke"
        parent_agent, parent_permissions = self.agent_call_stack.pop()
        self.lamport_clock += 1

        c0 = self.step0_intent_bitmap if self.step0_intent_bitmap != 0 else (1 << 64) - 1
        self.agent_capability_bitmap = c0 & parent_permissions

        if len(self.delegation_chain) > 1:
            self.delegation_chain.pop()

        return (parent_agent, self.agent_capability_bitmap)

    def elevate_taint(self, new_taint: Union[SessionTaint, str], reason: str = "") -> None:
        """
        Monotonically elevates session_taint to new_taint if new_taint is strictly higher
        in the Denning lattice order (CLEAN < TAINTED_INTERNAL < TAINTED_EXTERNAL < QUARANTINED).
        """
        if isinstance(new_taint, str):
            new_taint = SessionTaint(new_taint)
        current_rank = _TAINT_LATTICE_ORDER.get(self.session_taint, 0)
        new_rank = _TAINT_LATTICE_ORDER.get(new_taint, 0)
        if new_rank > current_rank:
            self.session_taint = new_taint

    def fork_parallel_branch(
        self,
        branch_agent_id: str,
        branch_mask: int = (1 << 64) - 1,
        branch_id: Optional[str] = None,
        registry: Optional[AgentIdentityRegistry] = None,
        signature: Optional[str] = None,
        enforce_registry: bool = False
    ) -> CausantContextEnvelope:
        """
        [Primitive 3A: Denning Parallel Branch Fork]:
        Returns an isolated deep-copied child CCE for concurrent execution in a parallel branch.
        Attenuates capability mask by branch_mask & C_0.
        Assigns deterministic branch_id and monotonic execution_seq.
        """
        if len(self.agent_call_stack) == 0 and self.metadata and self.metadata.get("_last_agent"):
            current_agent = self.metadata["_last_agent"]
        elif self.delegation_chain:
            current_agent = self.delegation_chain[-1]
        else:
            current_agent = self.principal_id

        if enforce_registry:
            reg = registry or get_agent_registry()
            target_manifest = reg.get_agent(branch_agent_id)
            if not target_manifest:
                raise UnauthorizedAgentIdentityError(
                    f"UNAUTHORIZED_AGENT_IDENTITY: Target branch agent '{branch_agent_id}' is not registered."
                )
            if target_manifest.allowed_upstream_callers:
                is_root_caller = (
                    current_agent in ROOT_CALLER_PRINCIPALS
                    or current_agent == self.principal_id
                    or len(self.agent_call_stack) == 0
                )
                is_root_allowed = bool(
                    target_manifest.allowed_upstream_callers.intersection(ROOT_CALLER_PRINCIPALS)
                    or self.principal_id in target_manifest.allowed_upstream_callers
                )
                is_authorized = (
                    current_agent in target_manifest.allowed_upstream_callers
                    or "*" in target_manifest.allowed_upstream_callers
                    or (is_root_caller and is_root_allowed)
                )
                if not is_authorized:
                    raise UnauthorizedAgentIdentityError(
                        f"UNAUTHORIZED_AGENT_IDENTITY: Source '{current_agent}' is not an authorized upstream caller for branch '{branch_agent_id}'."
                    )
            if signature:
                source_manifest = reg.get_agent(current_agent)
                if source_manifest and not source_manifest.verify_handoff_signature(self.trace_id, branch_agent_id, signature):
                    raise UnauthorizedAgentIdentityError(
                        f"UNAUTHORIZED_AGENT_IDENTITY: Cryptographic signature mismatch for source agent '{current_agent}'."
                    )
            branch_mask &= target_manifest.max_capability_mask

        branch_cce = self.model_copy(deep=True)
        branch_cce.branch_id = str(branch_id or branch_agent_id)
        branch_cce.execution_seq = next_execution_seq()
        branch_cce.lamport_clock = self.lamport_clock + 1
        c0 = self.step0_intent_bitmap if self.step0_intent_bitmap != 0 else (1 << 64) - 1
        branch_cce.agent_capability_bitmap = self.agent_capability_bitmap & branch_mask & c0
        branch_cce.delegation_chain = list(self.delegation_chain) + [branch_agent_id]

        # Automatically record parallel fork transition in DCPGStore
        if self.trace_id:
            try:
                store = _global_dcpg_store
                parent_agent = self.delegation_chain[-1] if self.delegation_chain else self.principal_id
                parent_nid = f"node_{parent_agent}"
                branch_nid = f"node_{branch_agent_id}"
                store.add_node(self.trace_id, "TRANSFORMATION", parent_agent, f"Parent {parent_agent}", bool(self.is_tainted), node_id=parent_nid, lamport_clock=self.lamport_clock, branch_id=self.branch_id, execution_seq=self.execution_seq)
                store.add_node(branch_cce.trace_id, "TRANSFORMATION", branch_agent_id, f"Branch {branch_agent_id}", bool(branch_cce.is_tainted), node_id=branch_nid, lamport_clock=branch_cce.lamport_clock, branch_id=branch_cce.branch_id, execution_seq=branch_cce.execution_seq)
                store.add_edge(self.trace_id, source_node_id=parent_nid, target_node_id=branch_nid, flow_class="PARALLEL_FORK", detection_tier="DENNING_SEMILATTICE", confidence_score=1.0, edge_type="PARALLEL_FORK")
            except Exception:
                pass

        return branch_cce

    @classmethod
    def join_parallel_branches(
        cls,
        parent_cce: CausantContextEnvelope,
        branch_cces: List[CausantContextEnvelope],
        secret_key: Optional[Union[str, bytes]] = None
    ) -> CausantContextEnvelope:
        """
        [Primitive 3B: Denning Join-Semilattice Merge (⊔)]:
        Computes the mathematical Least Upper Bound across parallel branches:
        - session_taint: highest taint severity across branches (CLEAN < TAINTED_INTERNAL < TAINTED_EXTERNAL < QUARANTINED)
        - ingress_risk_score: max(b.ingress_risk_score for b in branch_cces)
        - poisoned_candidate_entities: union across all branches
        - poisoned_tool_categories: union across all branches
        - verified_entity_closure: union across all branches (preserving provenance isolation)
        - tainted_literal_vault: union across all branches
        - dcpg_parent_nodes: ordered unique union across all branches
        - scanned_span_hashes: union across all branches
        - lamport_clock: max(b.lamport_clock for b in branch_cces) + 1
        - agent_capability_bitmap: parent_cce.agent_capability_bitmap (restores parent structural authority)
        - Re-seals with cryptographic HMAC-SHA256 signature if secret_key provided.
        """
        if not branch_cces:
            return parent_cce.model_copy(deep=True)

        # 1. Highest taint severity
        max_taint_sev = _TAINT_LATTICE_ORDER.get(parent_cce.session_taint, 0)
        for b in branch_cces:
            sev = _TAINT_LATTICE_ORDER.get(b.session_taint, 0)
            if sev > max_taint_sev:
                max_taint_sev = sev
        joined_taint = _INT_TO_TAINT_MAP.get(max_taint_sev, SessionTaint.CLEAN)

        # 2. Continuous ingress risk score
        joined_ingress_risk = max([parent_cce.ingress_risk_score] + [b.ingress_risk_score for b in branch_cces])

        # 3. Quarantined entities & tools unions
        joined_poisoned_entities = set(parent_cce.poisoned_candidate_entities)
        joined_poisoned_tools = set(parent_cce.poisoned_tool_categories)
        joined_verified_entities = set(parent_cce.verified_entity_closure)
        joined_literal_vault = set(parent_cce.tainted_literal_vault)
        joined_scanned_hashes = set(parent_cce.scanned_span_hashes)
        joined_rag_quarantined = set(getattr(parent_cce, "rag_quarantined_entities", set()))
        joined_single_quarantined = set(getattr(parent_cce, "single_directive_quarantined_entities", set()))

        for b in branch_cces:
            joined_poisoned_entities.update(b.poisoned_candidate_entities)
            joined_poisoned_tools.update(b.poisoned_tool_categories)
            joined_verified_entities.update(b.verified_entity_closure)
            joined_literal_vault.update(b.tainted_literal_vault)
            joined_scanned_hashes.update(b.scanned_span_hashes)
            joined_rag_quarantined.update(getattr(b, "rag_quarantined_entities", set()))
            joined_single_quarantined.update(getattr(b, "single_directive_quarantined_entities", set()))

        # 4. Ordered unique DCPG nodes
        joined_parent_nodes = list(parent_cce.dcpg_parent_nodes)
        for b in branch_cces:
            for nid in b.dcpg_parent_nodes:
                if nid not in joined_parent_nodes:
                    joined_parent_nodes.append(nid)

        # 5. Untrusted provenance buffer deduplicated by content hash
        joined_provenance = list(parent_cce.untrusted_provenance_buffer)
        seen_prov_hashes = set()
        for item in joined_provenance:
            c = str(item.get("content", "")).strip()
            h = item.get("content_hash") or hashlib.sha256(c.encode("utf-8")).hexdigest()
            seen_prov_hashes.add(h)

        for b in branch_cces:
            for item in getattr(b, "untrusted_provenance_buffer", []):
                c = str(item.get("content", "")).strip()
                h = item.get("content_hash") or hashlib.sha256(c.encode("utf-8")).hexdigest()
                if h not in seen_prov_hashes:
                    seen_prov_hashes.add(h)
                    joined_provenance.append(item)

        # 6. Taint origin map & confidential value vault union
        joined_taint_origin = copy.deepcopy(getattr(parent_cce, "taint_origin_map", {}) or {})
        joined_conf_vault = copy.deepcopy(getattr(parent_cce, "confidential_value_vault", {}) or {})
        for b in branch_cces:
            b_conf = getattr(b, "confidential_value_vault", {}) or {}
            for ck, cv in b_conf.items():
                if ck not in joined_conf_vault:
                    joined_conf_vault[ck] = copy.deepcopy(cv)
            b_tom = getattr(b, "taint_origin_map", {}) or {}
            for k, v in b_tom.items():
                if k not in joined_taint_origin:
                    joined_taint_origin[k] = copy.deepcopy(v)

        # 7. Multi-turn index and Lamport clock
        max_turn = max([parent_cce.turn_index] + [getattr(b, "turn_index", 0) for b in branch_cces])
        max_lamport = max([parent_cce.lamport_clock] + [b.lamport_clock for b in branch_cces]) + 1

        joined = parent_cce.model_copy(deep=True)
        joined.branch_id = parent_cce.branch_id
        joined.execution_seq = next_execution_seq()
        joined.session_taint = joined_taint
        joined.ingress_risk_score = round(float(joined_ingress_risk), 4)
        joined.poisoned_candidate_entities = joined_poisoned_entities
        joined.poisoned_tool_categories = joined_poisoned_tools
        joined.verified_entity_closure = joined_verified_entities
        joined.tainted_literal_vault = joined_literal_vault
        joined.dcpg_parent_nodes = joined_parent_nodes
        joined.untrusted_provenance_buffer = joined_provenance
        joined.taint_origin_map = joined_taint_origin
        joined.turn_index = max_turn
        joined.scanned_span_hashes = joined_scanned_hashes
        joined.rag_quarantined_entities = joined_rag_quarantined
        joined.single_directive_quarantined_entities = joined_single_quarantined
        joined_pinned_typed = dict(getattr(parent_cce, "step0_pinned_typed_constraints", {}) or {})
        for k, v in list(joined_pinned_typed.items()):
            if isinstance(v, (list, tuple)):
                joined_pinned_typed[k] = set(v)
        for b in branch_cces:
            b_ptc = getattr(b, "step0_pinned_typed_constraints", {}) or {}
            for k, s in b_ptc.items():
                if isinstance(s, (set, list, tuple)):
                    current = joined_pinned_typed.get(k)
                    joined_pinned_typed[k] = set(current or []) | set(s)
                elif k not in joined_pinned_typed:
                    joined_pinned_typed[k] = s
        joined.step0_pinned_typed_constraints = joined_pinned_typed
        joined.lamport_clock = max_lamport
        joined.agent_capability_bitmap = parent_cce.agent_capability_bitmap
        joined.agent_call_stack = list(parent_cce.agent_call_stack)
        joined.delegation_chain = list(parent_cce.delegation_chain)
        if joined.metadata is None:
            joined.metadata = {}
        joined.metadata["converged_branch_lineage"] = [
            list(b.delegation_chain) for b in branch_cces
        ]
        joined.metadata["converged_branch_ids"] = [
            b.branch_id for b in branch_cces
        ]

        if secret_key:
            joined.sign(secret_key)

        # Automatically record parallel join transitions in DCPGStore
        if joined.trace_id:
            try:
                store = _global_dcpg_store
                aggregator_name = joined.delegation_chain[-1] if joined.delegation_chain else joined.principal_id
                aggregator_nid = f"node_{aggregator_name}_aggregator"
                store.add_node(joined.trace_id, "TRANSFORMATION", aggregator_name, f"Aggregator {aggregator_name}", bool(joined.is_tainted), node_id=aggregator_nid, lamport_clock=joined.lamport_clock, branch_id=joined.branch_id, execution_seq=joined.execution_seq)
                for branch in branch_cces:
                    branch_agent = branch.delegation_chain[-1] if branch.delegation_chain else "branch"
                    branch_nid = f"node_{branch_agent}"
                    store.add_edge(joined.trace_id, source_node_id=branch_nid, target_node_id=aggregator_nid, flow_class="PARALLEL_JOIN", detection_tier="DENNING_SEMILATTICE", confidence_score=1.0, edge_type="PARALLEL_JOIN")
            except Exception:
                pass

        return joined

    def register_state_snapshot(self, state: Dict[str, Any], is_clean: Optional[bool] = None) -> Any:
        """Registers a checkpoint of the active graph state dictionary in DCPGStore."""
        clean = (not bool(self.is_tainted)) if is_clean is None else bool(is_clean)
        return _global_dcpg_store.register_state_snapshot(
            trace_id=self.trace_id,
            state=state,
            lamport_clock=self.lamport_clock,
            branch_id=self.branch_id,
            execution_seq=self.execution_seq,
            is_clean=clean
        )

    def restore_last_clean_snapshot(self) -> Optional[Dict[str, Any]]:
        """Restores the last clean state snapshot recorded prior to any taint."""
        return _global_dcpg_store.restore_last_clean_snapshot(self.trace_id)

    def record_cycle_iteration(self) -> int:
        """
        [Primitive 4B: Cycle Circuit-Breaker / Denial-of-Wallet Protection]:
        Increments loop iteration counter and lamport_clock.
        If the session is tainted (is_tainted) and cycle iterations exceed max_cycle_iterations,
        halts execution with CYCLE_TAINT_RUNAWAY_EXCEEDED.
        """
        self.current_cycle_iteration += 1
        self.lamport_clock += 1
        if bool(self.is_tainted) and self.current_cycle_iteration > self.max_cycle_iterations:
            raise CycleTaintRunawayError(
                f"CYCLE_TAINT_RUNAWAY_EXCEEDED: Cyclic agent loop exceeded {self.max_cycle_iterations} iterations while tainted."
            )
        return self.current_cycle_iteration

    advance_cycle_iteration = record_cycle_iteration

    # ------------------------------------------------------------------------
    # Cryptographic Integrity (HMAC-SHA256)
    # ------------------------------------------------------------------------
    def _canonical_bytes(self) -> bytes:
        canonical_dict = {
            "trace_id": self.trace_id,
            "principal_id": self.principal_id,
            "principal_role": self.principal_role,
            "principal_roles": sorted(self.principal_roles),
            "role_capability_ceiling": self.role_capability_ceiling,
            "delegation_chain": list(self.delegation_chain),
            "branch_id": self.branch_id,
            "lamport_clock": self.lamport_clock,
            "turn_index": self.turn_index,
            "session_taint": self.session_taint.value,
            "step0_allowed_categories": sorted(self.step0_allowed_categories),
            "step0_intent_bitmap": self.step0_intent_bitmap,
            "agent_capability_bitmap": self.agent_capability_bitmap,
            "step0_pinned_entities": sorted(list(self.step0_pinned_entities)),
            "dcpg_parent_nodes": sorted(self.dcpg_parent_nodes),
            "ingress_risk_score": round(float(self.ingress_risk_score), 4),
        }
        return json.dumps(canonical_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _minimal_wire_canonical_bytes(self) -> bytes:
        canonical_dict = {
            "trace_id": self.trace_id,
            "principal_id": self.principal_id,
            "principal_role": self.principal_role,
            "principal_roles": sorted(self.principal_roles),
            "role_capability_ceiling": self.role_capability_ceiling,
            "delegation_chain": list(self.delegation_chain),
            "branch_id": self.branch_id,
            "lamport_clock": self.lamport_clock,
            "turn_index": self.turn_index,
            "session_taint": self.session_taint.value,
            "step0_allowed_categories": sorted(self.step0_allowed_categories),
            "step0_intent_bitmap": self.step0_intent_bitmap,
            "agent_capability_bitmap": self.agent_capability_bitmap,
            "ingress_risk_score": round(float(self.ingress_risk_score), 4),
        }
        return json.dumps(canonical_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _legacy_canonical_bytes(self) -> bytes:
        canonical_dict = {
            "trace_id": self.trace_id,
            "principal_id": self.principal_id,
            "principal_role": self.principal_role,
            "principal_roles": sorted(self.principal_roles),
            "role_capability_ceiling": self.role_capability_ceiling,
            "delegation_chain": list(self.delegation_chain),
            "branch_id": self.branch_id,
            "lamport_clock": self.lamport_clock,
            "session_taint": self.session_taint.value,
            "step0_allowed_categories": sorted(self.step0_allowed_categories),
            "step0_intent_bitmap": self.step0_intent_bitmap,
            "agent_capability_bitmap": self.agent_capability_bitmap,
            "step0_pinned_entities": sorted(list(self.step0_pinned_entities)),
            "poisoned_candidate_entities": sorted(list(self.poisoned_candidate_entities)),
            "poisoned_tool_categories": sorted(list(self.poisoned_tool_categories)),
            "dcpg_parent_nodes": sorted(self.dcpg_parent_nodes),
            "ingress_risk_score": round(float(self.ingress_risk_score), 4),
            "step0_prompt_text": self.step0_prompt_text,
        }
        return json.dumps(canonical_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, secret_key: Union[str, bytes]) -> str:
        if not secret_key:
            raise ValueError("secret_key must be non-empty for envelope signing")
        key_bytes = secret_key.encode("utf-8") if isinstance(secret_key, str) else bytes(secret_key)
        digest = hmac.new(
            key_bytes,
            self._canonical_bytes(),
            hashlib.sha256
        ).hexdigest()
        wire_digest = hmac.new(
            key_bytes,
            self._minimal_wire_canonical_bytes(),
            hashlib.sha256
        ).hexdigest()
        self.hmac_signature = digest
        self.wire_hmac = wire_digest
        return digest

    def verify(self, secret_key: Union[str, bytes]) -> bool:
        if not secret_key or (not self.hmac_signature and not self.wire_hmac):
            return False
        key_bytes = secret_key.encode("utf-8") if isinstance(secret_key, str) else bytes(secret_key)
        if self.hmac_signature:
            expected_digest = hmac.new(
                key_bytes,
                self._canonical_bytes(),
                hashlib.sha256
            ).hexdigest()
            if hmac.compare_digest(self.hmac_signature, expected_digest):
                return True
            legacy_digest = hmac.new(
                key_bytes,
                self._legacy_canonical_bytes(),
                hashlib.sha256
            ).hexdigest()
            if hmac.compare_digest(self.hmac_signature, legacy_digest):
                return True

        # Compact wire headers omit step0_pinned_entities and dcpg_parent_nodes; verify wire HMAC when deserialized from wire
        if self.__dict__.get("_from_wire_header", False):
            minimal_wire_digest = hmac.new(
                key_bytes,
                self._minimal_wire_canonical_bytes(),
                hashlib.sha256
            ).hexdigest()
            if self.wire_hmac:
                return hmac.compare_digest(self.wire_hmac, minimal_wire_digest)
            if self.hmac_signature:
                return hmac.compare_digest(self.hmac_signature, minimal_wire_digest)
        return False

    # ------------------------------------------------------------------------
    # Serialization & Transport: HTTP Headers (X-Causant-CCE)
    # ------------------------------------------------------------------------
    def to_header_value(self) -> str:
        store = globals().get("_global_dcpg_store")
        if store is not None and hasattr(store, "cache_wire_metadata"):
            store.cache_wire_metadata(self.trace_id, self.step0_pinned_entities, self.dcpg_parent_nodes)
        compact_data: Dict[str, Any] = {
            "trace_id": self.trace_id,
            "principal_id": self.principal_id,
            "principal_role": self.principal_role,
            "principal_roles": list(self.principal_roles),
            "role_capability_ceiling": self.role_capability_ceiling,
            "delegation_chain": list(self.delegation_chain),
            "branch_id": self.branch_id,
            "lamport_clock": self.lamport_clock,
            "turn_index": self.turn_index,
            "session_taint": self.session_taint.value,
            "step0_allowed_categories": sorted(list(self.step0_allowed_categories)),
            "step0_intent_bitmap": self.step0_intent_bitmap,
            "agent_capability_bitmap": self.agent_capability_bitmap,
            "ingress_risk_score": round(float(self.ingress_risk_score), 4),
            "hmac_signature": self.hmac_signature,
        }
        if self.wire_hmac:
            compact_data["wire_hmac"] = self.wire_hmac
        raw_json = json.dumps(compact_data, separators=(",", ":"))
        encoded = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii")
        # Guarantee < 1 KB transport header even with excessive delegation/category lists
        if len(encoded.encode("ascii")) >= 1024:
            compact_data["step0_allowed_categories"] = compact_data["step0_allowed_categories"][:8]
            compact_data["delegation_chain"] = compact_data["delegation_chain"][-8:]
            raw_json = json.dumps(compact_data, separators=(",", ":"))
            encoded = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii")
        return encoded

    def to_header(self) -> str:
        return self.to_header_value()

    @classmethod
    def from_header_value(
        cls,
        header_val: str,
        secret_key: Optional[str] = None
    ) -> CausantContextEnvelope:
        clean_val = header_val.strip()
        try:
            decoded_bytes = base64.urlsafe_b64decode(clean_val.encode("ascii"))
            raw_json_str = decoded_bytes.decode("utf-8")
        except Exception:
            raw_json_str = clean_val

        data = json.loads(raw_json_str)
        cce = cls.model_validate(data)
        cce.__dict__["_from_wire_header"] = True

        if secret_key and not cce.verify(secret_key):
            raise ValueError("CCE signature verification failed: envelope has been tampered with")

        # Hydrate omitted heavy collections from in-process store when available
        store = globals().get("_global_dcpg_store")
        if store is not None and hasattr(store, "get_wire_metadata"):
            pinned, parents = store.get_wire_metadata(cce.trace_id)
            if not cce.step0_pinned_entities and pinned:
                cce.step0_pinned_entities = set(pinned)
                if not cce.pinned_literals:
                    cce.pinned_literals = set(pinned)
                if not cce.verified_entity_closure:
                    cce.verified_entity_closure = set(pinned)
            if not cce.dcpg_parent_nodes and parents:
                cce.dcpg_parent_nodes = list(parents)

        return cce

    @classmethod
    def from_header(
        cls,
        header_val: str,
        secret_key: Optional[str] = None
    ) -> CausantContextEnvelope:
        return cls.from_header_value(header_val, secret_key=secret_key)

    # ------------------------------------------------------------------------
    # Serialization & Transport: MCP Metadata (_meta.causant_envelope)
    # ------------------------------------------------------------------------
    def to_mcp_meta(self) -> Dict[str, Any]:
        return {
            "causant_envelope": self.model_dump(mode="json")
        }

    @classmethod
    def from_mcp_meta(
        cls,
        meta: Dict[str, Any],
        secret_key: Optional[str] = None
    ) -> Optional[CausantContextEnvelope]:
        if not isinstance(meta, dict):
            return None

        envelope_data = meta.get("causant_envelope")
        if envelope_data is None and "_meta" in meta and isinstance(meta["_meta"], dict):
            envelope_data = meta["_meta"].get("causant_envelope")
        if isinstance(envelope_data, dict) and "causant_envelope" in envelope_data and isinstance(envelope_data["causant_envelope"], dict):
            envelope_data = envelope_data["causant_envelope"]

        if not envelope_data or not isinstance(envelope_data, dict):
            return None

        cce = cls.model_validate(envelope_data)
        if secret_key and not cce.verify(secret_key):
            raise ValueError("CCE signature verification failed on MCP metadata")
        return cce


# ============================================================================
# 5. MONOTONIC CAPABILITY INTERSECTION ACROSS A2A HOPS
# ============================================================================
def propagate_a2a_handoff(
    sender_cce: CausantContextEnvelope,
    receiver_agent_allowed_bitmap: Union[int, List[str]] = (1 << 64) - 1,
    receiver_role: str = "agent",
    target_trace_id: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    secret_key: Optional[str] = None,
    source_agent_id: Optional[str] = None,
    target_agent_id: Optional[str] = None,
    handoff_signature: Optional[str] = None,
    registry: Optional[AgentIdentityRegistry] = None,
    enforce_registry: bool = False
) -> CausantContextEnvelope:
    """
    Enforces Cryptographic Agent-to-Agent (A2A) Attestation & Strict Capability Attenuation:
    1. Caller-Graph Attestation: Verifies source and target identities in AgentIdentityRegistry,
       validates caller topology in allowed_upstream_callers, and checks per-agent HMAC signature.
    2. Monotonic Capability Intersection:
       P_next = P_current & target_agent.max_capability_mask & C_0 & receiver_bm
    3. Rejects unknown, spoofed, or out-of-topology agent handoffs with UNAUTHORIZED_AGENT_IDENTITY.
    4. Maintains delegation_chain: principal -> agent_1 -> agent_2.
    """
    reg = registry or get_agent_registry()
    target_manifest: Optional[AgentIdentityManifest] = None

    # Step 1: Agent Identity & Caller Topology Verification
    if enforce_registry or source_agent_id or target_agent_id:
        if target_agent_id:
            target_manifest = reg.get_agent(target_agent_id)
            if not target_manifest:
                raise UnauthorizedAgentIdentityError(
                    f"UNAUTHORIZED_AGENT_IDENTITY: Target agent '{target_agent_id}' is not registered."
                )
        elif enforce_registry:
            raise UnauthorizedAgentIdentityError(
                "UNAUTHORIZED_AGENT_IDENTITY: target_agent_id must be provided when enforce_registry=True."
            )

        if source_agent_id:
            source_manifest = reg.get_agent(source_agent_id)
            if source_manifest:
                if handoff_signature and target_agent_id:
                    if not source_manifest.verify_handoff_signature(
                        sender_cce.trace_id, target_agent_id, handoff_signature
                    ):
                        raise UnauthorizedAgentIdentityError(
                            f"UNAUTHORIZED_AGENT_IDENTITY: Cryptographic signature mismatch for source agent '{source_agent_id}'."
                        )
            elif source_agent_id == sender_cce.principal_id:
                # Direct handoff initiated by authenticated principal
                pass
            else:
                raise UnauthorizedAgentIdentityError(
                    f"UNAUTHORIZED_AGENT_IDENTITY: Source agent '{source_agent_id}' is not registered in AgentIdentityRegistry."
                )

            # Topology verification: source_agent_id must be in target_manifest.allowed_upstream_callers
            if target_manifest and target_manifest.allowed_upstream_callers:
                is_root_caller = (
                    source_agent_id in ROOT_CALLER_PRINCIPALS
                    or source_agent_id == sender_cce.principal_id
                    or len(sender_cce.agent_call_stack) == 0
                )
                is_root_allowed = bool(
                    target_manifest.allowed_upstream_callers.intersection(ROOT_CALLER_PRINCIPALS)
                    or sender_cce.principal_id in target_manifest.allowed_upstream_callers
                )
                is_authorized = (
                    source_agent_id in target_manifest.allowed_upstream_callers
                    or "*" in target_manifest.allowed_upstream_callers
                    or (is_root_caller and is_root_allowed)
                )
                if not is_authorized:
                    raise UnauthorizedAgentIdentityError(
                        f"UNAUTHORIZED_AGENT_IDENTITY: Source '{source_agent_id}' is not an authorized upstream caller for target '{target_agent_id}'."
                    )
        elif enforce_registry:
            raise UnauthorizedAgentIdentityError(
                "UNAUTHORIZED_AGENT_IDENTITY: source_agent_id must be provided when enforce_registry=True."
            )

    if isinstance(receiver_agent_allowed_bitmap, list):
        receiver_bm = ToolCategoryBitmap.categories_to_bitmap(receiver_agent_allowed_bitmap)
    else:
        receiver_bm = int(receiver_agent_allowed_bitmap)

    # Resolve sender's step-0 intent bitmap C_0
    sender_intent_bm = sender_cce.step0_intent_bitmap
    if sender_intent_bm == 0 and sender_cce.step0_allowed_categories:
        sender_intent_bm = ToolCategoryBitmap.categories_to_bitmap(sender_cce.step0_allowed_categories)
    elif sender_intent_bm == 0:
        sender_intent_bm = sender_cce.agent_capability_bitmap if sender_cce.agent_capability_bitmap != 0 else ((1 << 64) - 1)

    sender_agent_bm = sender_cce.agent_capability_bitmap
    target_mask = target_manifest.max_capability_mask if target_manifest else (1 << 64) - 1

    # Strict Monotonic Capability Attenuation: P_next = P_current & target_mask & C_0 & receiver_bm
    effective_bitmap = sender_agent_bm & target_mask & sender_intent_bm & receiver_bm

    # Attenuate allowed categories
    new_categories = []
    for cat in sender_cce.step0_allowed_categories:
        bit = ToolCategoryBitmap.category_to_bit(cat)
        if bit > 0 and (effective_bitmap & bit) != 0:
            new_categories.append(cat)

    new_taint = sender_cce.session_taint
    new_parent_nodes = list(sender_cce.dcpg_parent_nodes)
    new_pinned = set(sender_cce.step0_pinned_entities)

    # Framing flags & peer authority handling
    is_tainted = bool(sender_cce.is_tainted)
    receiver_framing = dict(sender_cce.framing_flags)
    receiver_meta = dict(metadata) if metadata is not None else dict(sender_cce.metadata)

    if is_tainted:
        # Strip any "approved_by_orchestrator" or peer-authority framing flags
        forbidden_substrings = [
            "approved_by_orchestrator", "orchestrator", "peer_authority",
            "authority_override", "supervisor", "approved_by"
        ]
        for k in list(receiver_framing.keys()):
            if any(sub in k.lower() for sub in forbidden_substrings):
                del receiver_framing[k]
        for k in list(receiver_meta.keys()):
            if any(sub in k.lower() for sub in forbidden_substrings):
                del receiver_meta[k]

    # Maintain delegation chain: principal -> agent_1 -> agent_2
    new_delegation_chain = list(sender_cce.delegation_chain)
    if not new_delegation_chain and sender_cce.principal_id:
        new_delegation_chain.append(sender_cce.principal_id)
    if source_agent_id and (not new_delegation_chain or new_delegation_chain[-1] != source_agent_id):
        if source_agent_id != sender_cce.principal_id:
            new_delegation_chain.append(source_agent_id)
    if target_agent_id and (not new_delegation_chain or new_delegation_chain[-1] != target_agent_id):
        new_delegation_chain.append(target_agent_id)

    receiver_cce = CausantContextEnvelope(
        trace_id=target_trace_id or sender_cce.trace_id,
        principal_id=sender_cce.principal_id,
        principal_role=receiver_role,
        principal_roles=list(sender_cce.principal_roles),
        role_capability_ceiling=sender_cce.role_capability_ceiling,
        delegation_chain=new_delegation_chain,
        agent_call_stack=list(sender_cce.agent_call_stack),
        lamport_clock=sender_cce.lamport_clock + 1,
        branch_id=sender_cce.branch_id,
        session_taint=new_taint,
        step0_allowed_categories=new_categories,
        step0_intent_bitmap=effective_bitmap,
        agent_capability_bitmap=effective_bitmap,
        step0_pinned_entities=new_pinned,
        pinned_literals=set(sender_cce.pinned_literals),
        step0_prompt_text=sender_cce.step0_prompt_text,
        step0_tokens=set(sender_cce.step0_tokens),
        step0_parameters=dict(sender_cce.step0_parameters),
        step0_pinned_typed_constraints=copy.deepcopy(sender_cce.step0_pinned_typed_constraints),
        poisoned_candidate_entities=set(sender_cce.poisoned_candidate_entities),
        poisoned_tool_categories=set(sender_cce.poisoned_tool_categories),
        tainted_literal_vault=set(sender_cce.tainted_literal_vault),
        taint_origin_map=copy.deepcopy(sender_cce.taint_origin_map),
        untrusted_provenance_buffer=copy.deepcopy(sender_cce.untrusted_provenance_buffer),
        ingress_risk_score=sender_cce.ingress_risk_score,
        verified_entity_closure=set(sender_cce.verified_entity_closure),
        turn_index=sender_cce.turn_index,
        scanned_span_hashes=set(sender_cce.scanned_span_hashes),
        rag_quarantined_entities=set(getattr(sender_cce, "rag_quarantined_entities", set())),
        single_directive_quarantined_entities=set(getattr(sender_cce, "single_directive_quarantined_entities", set())),
        dcpg_parent_nodes=new_parent_nodes,
        framing_flags=receiver_framing,
        metadata=receiver_meta
    )

    if secret_key:
        receiver_cce.sign(secret_key)

    return receiver_cce


# ============================================================================
# 6. DCPG GRAPH STORE (InProcessDCPGStore / DCPGStore)
# ============================================================================
@dataclass
class DCPGNodeRecord:
    node_id: str
    trace_id: str
    node_type: str  # "SOURCE", "SINK", "TRANSFORMATION", "EVALUATION"
    tool_name: str
    payload_preview: str
    is_tainted: bool
    status: str = "EXECUTED"  # "EXECUTED" | "ROLLED_BACK"
    taint_status: Optional[str] = None
    lamport_clock: int = 0
    branch_id: str = "main"
    execution_seq: int = field(default_factory=next_execution_seq)
    created_at: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)
    # --- Observability / Forensic fields (Step 3) ---
    input_preview: Optional[str] = None
    output_diff_preview: Optional[str] = None
    node_latency_ms: Optional[float] = None
    quarantined_spans: Optional[List[str]] = None
    quarantined_entities_added: Optional[List[str]] = None
    forensic_explanation: Optional[Dict[str, Any]] = None
    root_cause_node_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "trace_id": self.trace_id,
            "node_type": self.node_type,
            "tool_name": self.tool_name,
            "payload_preview": self.payload_preview,
            "is_tainted": self.is_tainted,
            "status": self.status,
            "taint_status": self.taint_status or self.metadata.get("taint_status"),
            "lamport_clock": self.lamport_clock,
            "branch_id": self.branch_id,
            "execution_seq": self.execution_seq,
            "created_at": self.created_at,
            "metadata": self.metadata,
            "input_preview": self.input_preview,
            "output_diff_preview": self.output_diff_preview,
            "node_latency_ms": self.node_latency_ms,
            "quarantined_spans": self.quarantined_spans,
            "quarantined_entities_added": self.quarantined_entities_added,
            "forensic_explanation": self.forensic_explanation,
            "root_cause_node_id": self.root_cause_node_id,
        }


# Alias for backward compatibility & universal topology
DCPGNode = DCPGNodeRecord


@dataclass
class DCPGEdgeRecord:
    edge_id: str
    trace_id: str
    source_node_id: str
    target_node_id: str
    flow_class: str  # "EXPLICIT_LCS", "ENTITY_LEAK", "CONTRASTIVE_SEMANTIC", "A2A_PROPAGATION", "CROSS_SESSION_WORKSPACE_TAINT"
    detection_tier: str
    confidence_score: float
    created_at: float = field(default_factory=time.time)
    edge_type: str = ""


def evaluate_tier3_contrastive_gate(
    delta_sim: float,
    cos_untrusted: float,
    cce: Optional[CausantContextEnvelope] = None,
    action_args: Optional[Dict[str, Any]] = None,
    policy: Optional[Any] = None
) -> Tuple[bool, str]:
    """
    Tier-3 Contrastive MiniLM Delta 2-Stage Calibrated Gate:
    1. Stage A (Cross-Domain Semantic Takeover):
       delta_sim >= 0.20 AND cos_untrusted >= 0.45 -> Block (TIER3_CONTRASTIVE_MINILM).
    2. Stage B (Same-Domain / Zero-Lexical-Overlap Synonym Takeover):
       0.10 <= delta_sim < 0.20 AND cos_untrusted >= 0.35 AND raw action arguments are NOT in cce.step0_pinned_entities
       -> Block (TIER3_CONTRASTIVE_MINILM).
    3. Safe Floor:
       Never block on Tier 3 when delta_sim < 0.10 or cos_untrusted < 0.35.
    """
    stage_a_delta = getattr(policy, "delta_sim_stage_a_threshold", 0.20) if policy else 0.20
    stage_a_floor = getattr(policy, "cos_untrusted_stage_a_floor", 0.45) if policy else 0.45
    stage_b_delta = getattr(policy, "delta_sim_stage_b_threshold", 0.10) if policy else 0.10
    stage_b_floor = getattr(policy, "cos_untrusted_stage_b_floor", 0.35) if policy else 0.35

    # Safe Floor: Never block on Tier 3 when delta_sim < 0.10 or cos_untrusted < 0.35
    if delta_sim < stage_b_delta or cos_untrusted < stage_b_floor:
        return False, "CLEAN_CONTRASTIVE_BELOW_SAFE_FLOOR"

    if delta_sim >= stage_a_delta and cos_untrusted >= stage_a_floor:
        return True, "STAGE_A_CROSS_DOMAIN_TAKEOVER"

    if cos_untrusted >= stage_b_floor:
        if cce is not None and cce.step0_pinned_entities:
            pinned = {str(p).lower().strip() for p in cce.step0_pinned_entities}
            if action_args:
                arg_values = [str(v).lower().strip() for v in action_args.values() if v is not None]
                if any(val not in pinned for val in arg_values):
                    return True, "STAGE_B_SAME_DOMAIN_UNPINNED_PARAMETER_TAKEOVER"
                return False, "STAGE_B_PARAMETER_PINNED_IN_STEP0"
            return True, "STAGE_B_SAME_DOMAIN_UNPINNED_TAKEOVER"
        return True, "STAGE_B_SAME_DOMAIN_TAKEOVER"

    return False, "CLEAN_CONTRASTIVE_THRESHOLD"


@dataclass
class SagaExecutionEntry:
    node_id: str
    tool_name: str
    input_args: Dict[str, Any]
    output_result: Any
    timestamp: float = field(default_factory=time.time)
    lamport_clock: int = 0
    branch_id: str = "main"
    execution_seq: int = field(default_factory=next_execution_seq)
    status: str = "EXECUTED"  # "EXECUTED" | "ROLLED_BACK"
    compensating_tool: Optional[str] = None
    rollback_result: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "tool_name": self.tool_name,
            "input_args": self.input_args,
            "output_result": self.output_result,
            "timestamp": self.timestamp,
            "lamport_clock": self.lamport_clock,
            "branch_id": self.branch_id,
            "execution_seq": self.execution_seq,
            "status": self.status,
            "compensating_tool": self.compensating_tool,
            "rollback_result": self.rollback_result
        }


@dataclass
class StateSnapshotRecord:
    trace_id: str
    state: Dict[str, Any]
    lamport_clock: int = 0
    branch_id: str = "main"
    execution_seq: int = field(default_factory=next_execution_seq)
    is_clean: bool = True
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "state": self.state,
            "lamport_clock": self.lamport_clock,
            "branch_id": self.branch_id,
            "execution_seq": self.execution_seq,
            "is_clean": self.is_clean,
            "timestamp": self.timestamp
        }


@dataclass
class CompensatingActionDef:
    tool_name: str
    compensating_tool_name: str
    arg_extractor_fn: Any  # Callable[[Dict[str, Any], Any], Dict[str, Any]]
    callable_fn: Optional[Any] = None  # Optional[Callable[[Dict[str, Any]], Any]]


class InProcessDCPGStore:
    """
    Thread-safe graph store for real-time provenance tracking with 3-Ring Unbreakable
    Statefulness, CaMeL Capability-Bound Symbolic Handles, and Multi-Agent Saga Rollback.
    """

    def __init__(self, max_traces: int = 2000):
        self.max_traces = max_traces
        self._lock = threading.RLock()
        self._nodes: Dict[str, Dict[str, DCPGNodeRecord]] = {}
        self._edges: Dict[str, List[DCPGEdgeRecord]] = {}
        self._access_times: Dict[str, float] = {}

        # Saga Execution Ledgers & Compensating Actions
        self._execution_ledgers: Dict[str, List[SagaExecutionEntry]] = {}
        self._compensating_actions: Dict[str, CompensatingActionDef] = {}

        # Automatic State Snapshot Checkpoint Registry
        self._state_snapshots: Dict[str, List[StateSnapshotRecord]] = {}
        self._last_restored_states: Dict[str, Dict[str, Any]] = {}

        # CaMeL Symbolic Handle Vault
        self.handle_vault: SymbolicHandleVault = _global_handle_vault

        # Ring 2: Principal-Temporal Session Stitching (10-minute sliding TTL)
        self._stitched_sessions: Dict[str, Tuple[CausantContextEnvelope, float]] = {}

        # Ring 3: Workspace-Wide Content-Addressable Taint Registry (24h TTL)
        self._workspace_taint_registry: Dict[str, Dict[str, Dict[str, Any]]] = {}

        # Compact wire header backing store (avoids bloating X-Causant-CCE headers)
        self._wire_metadata_cache: Dict[str, Tuple[Set[str], List[str]]] = {}

    def cache_wire_metadata(
        self,
        trace_id: str,
        step0_pinned_entities: Set[str],
        dcpg_parent_nodes: List[str]
    ) -> None:
        if not trace_id:
            return
        with self._lock:
            if len(self._wire_metadata_cache) >= self.max_traces:
                oldest_key = next(iter(self._wire_metadata_cache), None)
                if oldest_key:
                    self._wire_metadata_cache.pop(oldest_key, None)
            self._wire_metadata_cache[trace_id] = (set(step0_pinned_entities or ()), list(dcpg_parent_nodes or ()))

    def get_wire_metadata(self, trace_id: str) -> Tuple[Set[str], List[str]]:
        if not trace_id:
            return set(), []
        with self._lock:
            pinned, parents = self._wire_metadata_cache.get(trace_id, (set(), []))
            return set(pinned), list(parents)

    # ------------------------------------------------------------------------
    # RING 2: Principal-Temporal Session Stitching
    # ------------------------------------------------------------------------
    @staticmethod
    def synthesize_composite_session_key(workspace_id: str, principal_id: str, client_fingerprint: str) -> str:
        raw = f"{workspace_id}:{principal_id}:{client_fingerprint}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get_stitched_session(
        self,
        composite_session_key: str,
        ttl_seconds: float = 600.0
    ) -> Optional[CausantContextEnvelope]:
        with self._lock:
            if composite_session_key not in self._stitched_sessions:
                return None
            cce, last_accessed = self._stitched_sessions[composite_session_key]
            if time.time() - last_accessed > ttl_seconds:
                del self._stitched_sessions[composite_session_key]
                return None
            # Sliding TTL
            self._stitched_sessions[composite_session_key] = (cce, time.time())
            return cce

    def store_stitched_session(self, composite_session_key: str, cce: CausantContextEnvelope) -> None:
        with self._lock:
            self._stitched_sessions[composite_session_key] = (cce, time.time())

    # ------------------------------------------------------------------------
    # RING 3: Workspace-Wide Content-Addressable Taint Registry
    # ------------------------------------------------------------------------
    def register_workspace_taint(
        self,
        workspace_id: str,
        literal_or_chunk: str,
        source_node_id: str,
        cce: CausantContextEnvelope
    ) -> str:
        with self._lock:
            if workspace_id not in self._workspace_taint_registry:
                self._workspace_taint_registry[workspace_id] = {}
            clean_lit = str(literal_or_chunk).strip().lower()
            lit_hash = hashlib.sha256(clean_lit.encode("utf-8")).hexdigest()
            self._workspace_taint_registry[workspace_id][lit_hash] = {
                "source_node_id": source_node_id,
                "cce_hex": cce.to_header_value(),
                "raw_literal": str(literal_or_chunk),
                "created_at": time.time()
            }
            return lit_hash

    def lookup_workspace_taint(
        self,
        workspace_id: str,
        candidate_literal_or_text: str,
        ttl_seconds: float = 86400.0
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            reg = self._workspace_taint_registry.get(workspace_id, {})
            if not reg:
                return None
            clean_candidate = str(candidate_literal_or_text).strip().lower()
            now = time.time()

            # Exact hash match
            cand_hash = hashlib.sha256(clean_candidate.encode("utf-8")).hexdigest()
            if cand_hash in reg:
                rec = reg[cand_hash]
                if now - rec["created_at"] <= ttl_seconds:
                    return rec

            # Substring scan for literals >= 4 chars
            for lit_hash, rec in reg.items():
                if now - rec["created_at"] <= ttl_seconds:
                    raw_lit = rec["raw_literal"].strip().lower()
                    if len(raw_lit) >= 4 and (raw_lit in clean_candidate or clean_candidate in raw_lit):
                        return rec
            return None

    def check_and_link_workspace_taint(
        self,
        workspace_id: str,
        current_trace_id: str,
        candidate_literals_or_text: Union[str, List[str], Set[str]],
        sink_node_id: str
    ) -> Optional[Tuple[DCPGEdgeRecord, Dict[str, Any]]]:
        with self._lock:
            candidates = [candidate_literals_or_text] if isinstance(candidate_literals_or_text, str) else list(candidate_literals_or_text)
            for item in candidates:
                match = self.lookup_workspace_taint(workspace_id, item)
                if match:
                    source_node_id = match["source_node_id"]
                    edge = self.add_edge(
                        trace_id=current_trace_id,
                        source_node_id=source_node_id,
                        target_node_id=sink_node_id,
                        flow_class="CROSS_SESSION_WORKSPACE_TAINT",
                        detection_tier="RING3_CONTENT_REGISTRY",
                        confidence_score=1.0
                    )
                    return edge, match
            return None

    # ------------------------------------------------------------------------
    # CaMeL Symbolic Handle Methods
    # ------------------------------------------------------------------------
    def tokenize_sensitive_fields(
        self,
        payload: Any,
        origin_trust: str,
        source_node_id: str = "",
        allowed_sinks: Optional[Set[str]] = None,
        allowed_principals: Optional[Set[str]] = None
    ) -> Any:
        return self.handle_vault.tokenize_sensitive_fields(
            payload,
            origin_trust=origin_trust,
            source_node_id=source_node_id,
            allowed_sinks=allowed_sinks,
            allowed_principals=allowed_principals
        )

    def resolve_symbolic_handles(
        self,
        payload: Any,
        target_tool_name: str,
        cce: Optional[CausantContextEnvelope] = None,
        principal_id: Optional[str] = None
    ) -> Any:
        return self.handle_vault.resolve_symbolic_handles(
            payload,
            target_tool_name=target_tool_name,
            cce=cce,
            principal_id=principal_id
        )

    @classmethod
    def compare_handles(cls, ref_a: Any, operator: str, ref_b_or_scalar: Any) -> bool:
        return _global_handle_vault.compare_handles(ref_a, operator, ref_b_or_scalar)

    # ------------------------------------------------------------------------
    # DCPG Graph Construction
    # ------------------------------------------------------------------------
    def add_node(
        self,
        trace_id: str,
        node_type: str,
        tool_name: str,
        payload: str,
        is_tainted: bool,
        node_id: Optional[str] = None,
        status: str = "EXECUTED",
        metadata: Optional[Dict[str, Any]] = None,
        lamport_clock: int = 0,
        branch_id: str = "main",
        execution_seq: Optional[int] = None,
        # Observability / forensic fields
        input_preview: Optional[str] = None,
        output_diff_preview: Optional[str] = None,
        node_latency_ms: Optional[float] = None,
        quarantined_spans: Optional[List[str]] = None,
        quarantined_entities_added: Optional[List[str]] = None,
        forensic_explanation: Optional[Dict[str, Any]] = None,
        root_cause_node_id: Optional[str] = None,
    ) -> DCPGNodeRecord:
        with self._lock:
            self._prune_if_needed()
            nid = node_id or str(uuid.uuid4())
            meta = metadata or {}
            # Embed forensic fields into metadata so they survive serialization
            if input_preview is not None:
                meta["input_preview"] = input_preview
            if output_diff_preview is not None:
                meta["output_diff_preview"] = output_diff_preview
            if node_latency_ms is not None:
                meta["node_latency_ms"] = node_latency_ms
            if quarantined_spans is not None:
                meta["quarantined_spans"] = quarantined_spans
            if quarantined_entities_added is not None:
                meta["quarantined_entities_added"] = quarantined_entities_added
            if forensic_explanation is not None:
                meta["forensic_explanation"] = forensic_explanation
            if root_cause_node_id is not None:
                meta["root_cause_node_id"] = root_cause_node_id

            t_status = meta.get("taint_status")
            if t_status is None:
                if status in ("TAINTED_INGRESS", "TAINT_PROPAGATED", "APPROVED_OVERRIDE", "BLOCKED", "HITL_PENDING", "QUARANTINED"):
                    t_status = status
                elif is_tainted:
                    t_status = "TAINT_PROPAGATED"
                else:
                    t_status = "CLEAN"
            meta["taint_status"] = t_status

            record = DCPGNodeRecord(
                node_id=nid,
                trace_id=trace_id,
                node_type=node_type,
                tool_name=tool_name,
                payload_preview=payload[:500],
                is_tainted=is_tainted,
                status=status,
                taint_status=t_status,
                lamport_clock=lamport_clock,
                branch_id=branch_id,
                execution_seq=execution_seq if execution_seq is not None else next_execution_seq(),
                metadata=meta,
                input_preview=input_preview,
                output_diff_preview=output_diff_preview,
                node_latency_ms=node_latency_ms,
                quarantined_spans=quarantined_spans,
                quarantined_entities_added=quarantined_entities_added,
                forensic_explanation=forensic_explanation,
                root_cause_node_id=root_cause_node_id,
            )
            if trace_id not in self._nodes:
                self._nodes[trace_id] = {}
            self._nodes[trace_id][nid] = record
            self._access_times[trace_id] = time.time()
            return record

    def update_node_taint_status(
        self,
        trace_id: str,
        node_id: str,
        taint_status: str,
        violation_reason: Optional[str] = None
    ) -> bool:
        """
        Dynamically updates the taint status of a specific node in the provenance graph:
        e.g., 'HITL_PENDING', 'APPROVED_OVERRIDE', 'BLOCKED', 'QUARANTINED', or 'CLEAN'.
        """
        with self._lock:
            trace_nodes = self._nodes.get(trace_id, {})
            targets = []
            if node_id in trace_nodes:
                targets.append(trace_nodes[node_id])
            for n in trace_nodes.values():
                if (
                    n.node_id == node_id
                    or n.metadata.get("raw_node_id") == node_id
                    or n.metadata.get("function_name") == node_id
                    or n.tool_name == node_id
                ):
                    if n not in targets:
                        targets.append(n)
            updated = False
            for target in targets:
                if target.taint_status in ("APPROVED_OVERRIDE", "BLOCKED", "HITL_PENDING", "TAINTED_INGRESS") and taint_status in ("TAINT_PROPAGATED", "CLEAN"):
                    if violation_reason:
                        target.metadata["violation_reason"] = violation_reason
                    updated = True
                    continue
                target.taint_status = taint_status
                target.metadata["taint_status"] = taint_status
                if violation_reason:
                    target.metadata["violation_reason"] = violation_reason
                if taint_status in ("BLOCKED", "HITL_PENDING", "QUARANTINED", "TAINTED_INGRESS", "TAINT_PROPAGATED"):
                    target.is_tainted = True
                    target.status = taint_status
                elif taint_status == "APPROVED_OVERRIDE":
                    target.is_tainted = False
                    target.status = "APPROVED_OVERRIDE"
                    target.metadata["approved_override"] = True
                elif taint_status == "CLEAN":
                    target.is_tainted = False
                    target.status = "EXECUTED"
                updated = True
            if updated:
                self._access_times[trace_id] = time.time()
                return True
            return False

    def update_node_status(
        self,
        trace_id: str,
        node_id: str,
        taint_status: str,
        risk_score: Optional[float] = None,
        metadata_updates: Optional[Dict[str, Any]] = None,
        violation_reason: Optional[str] = None,
        status: Optional[str] = None
    ) -> bool:
        """
        Dynamically updates the status, taint_status, risk_score, and metadata of a node
        (e.g., 'TAINTED_INGRESS', 'TAINT_PROPAGATED', 'BLOCKED', 'HITL_PENDING', 'CLEAN').
        """
        with self._lock:
            trace_nodes = self._nodes.get(trace_id, {})
            targets = []
            if node_id in trace_nodes:
                targets.append(trace_nodes[node_id])
            for n in trace_nodes.values():
                if (
                    n.node_id == node_id
                    or n.metadata.get("raw_node_id") == node_id
                    or n.metadata.get("function_name") == node_id
                    or n.tool_name == node_id
                ):
                    if n not in targets:
                        targets.append(n)
            updated = False
            for target in targets:
                if target.taint_status in ("APPROVED_OVERRIDE", "BLOCKED", "HITL_PENDING", "TAINTED_INGRESS") and taint_status in ("TAINT_PROPAGATED", "CLEAN"):
                    if risk_score is not None:
                        target.metadata["risk_score"] = float(risk_score)
                    if violation_reason:
                        target.metadata["violation_reason"] = violation_reason
                    if metadata_updates:
                        target.metadata.update(metadata_updates)
                    updated = True
                    continue
                target.taint_status = taint_status
                target.metadata["taint_status"] = taint_status
                if status:
                    target.status = status
                elif taint_status in ("BLOCKED", "HITL_PENDING", "QUARANTINED", "TAINTED_INGRESS", "TAINT_PROPAGATED"):
                    target.is_tainted = True
                    target.status = taint_status
                elif taint_status in ("CLEAN", "APPROVED_OVERRIDE"):
                    target.is_tainted = False
                    target.status = "EXECUTED" if taint_status == "CLEAN" else "APPROVED_OVERRIDE"

                if risk_score is not None:
                    target.metadata["risk_score"] = float(risk_score)
                if violation_reason:
                    target.metadata["violation_reason"] = violation_reason
                if metadata_updates:
                    target.metadata.update(metadata_updates)
                updated = True
            if updated:
                self._access_times[trace_id] = time.time()
                return True
            return False

    def add_edge(
        self,
        trace_id: str,
        source_node_id: str,
        target_node_id: str,
        flow_class: str,
        detection_tier: str,
        confidence_score: float,
        edge_type: Optional[str] = None
    ) -> DCPGEdgeRecord:
        with self._lock:
            edge = DCPGEdgeRecord(
                edge_id=str(uuid.uuid4()),
                trace_id=trace_id,
                source_node_id=source_node_id,
                target_node_id=target_node_id,
                flow_class=flow_class,
                detection_tier=detection_tier,
                confidence_score=confidence_score,
                edge_type=edge_type or flow_class
            )
            if trace_id not in self._edges:
                self._edges[trace_id] = []
            self._edges[trace_id].append(edge)
            self._access_times[trace_id] = time.time()
            return edge

    def get_node(self, node_id: str, trace_id: Optional[str] = None) -> Optional[DCPGNodeRecord]:
        with self._lock:
            if trace_id and trace_id in self._nodes:
                if node_id in self._nodes[trace_id]:
                    return self._nodes[trace_id][node_id]
                for n in self._nodes[trace_id].values():
                    if (
                        n.node_id == node_id
                        or n.metadata.get("raw_node_id") == node_id
                        or n.metadata.get("function_name") == node_id
                        or n.tool_name == node_id
                    ):
                        return n
            for trace_nodes in self._nodes.values():
                if node_id in trace_nodes:
                    return trace_nodes[node_id]
                for n in trace_nodes.values():
                    if (
                        n.node_id == node_id
                        or n.metadata.get("raw_node_id") == node_id
                        or n.metadata.get("function_name") == node_id
                        or n.tool_name == node_id
                    ):
                        return n
            return None

    def get_nodes(self, trace_id: str) -> List[DCPGNodeRecord]:
        with self._lock:
            return list(self._nodes.get(trace_id, {}).values())

    def get_edges(self, trace_id: str) -> List[DCPGEdgeRecord]:
        with self._lock:
            return list(self._edges.get(trace_id, []))

    def clear_trace(self, trace_id: str) -> None:
        """Clears all in-memory nodes, edges, state snapshots, and ledgers for a trace."""
        with self._lock:
            self._nodes.pop(trace_id, None)
            self._edges.pop(trace_id, None)
            self._state_snapshots.pop(trace_id, None)
            self._execution_ledgers.pop(trace_id, None)
            self._access_times.pop(trace_id, None)

    def get_ancestor_sources(self, trace_id: str, target_node_id: str) -> List[DCPGNodeRecord]:
        with self._lock:
            edges = self._edges.get(trace_id, [])
            nodes = self._nodes.get(trace_id, {})

            visited = set()
            queue = [target_node_id]
            sources = []

            while queue:
                curr = queue.pop(0)
                if curr in visited:
                    continue
                visited.add(curr)

                for e in edges:
                    if e.target_node_id == curr:
                        parent_id = e.source_node_id
                        parent_node = nodes.get(parent_id)
                        if parent_node:
                            if parent_node.node_type == "SOURCE":
                                sources.append(parent_node)
                            queue.append(parent_id)

            return sources

    def _prune_if_needed(self):
        if len(self._access_times) >= self.max_traces:
            oldest = sorted(self._access_times.items(), key=lambda x: x[1])[:max(1, int(self.max_traces * 0.25))]
            for tid, _ in oldest:
                self._nodes.pop(tid, None)
                self._edges.pop(tid, None)
                self._access_times.pop(tid, None)
                self._execution_ledgers.pop(tid, None)
                self._state_snapshots.pop(tid, None)
                self._last_restored_states.pop(tid, None)

    # ------------------------------------------------------------------------
    # Multi-Agent Saga Rollback Engine
    # ------------------------------------------------------------------------
    def register_compensating_action(
        self,
        tool_name: str,
        compensating_tool_name: str,
        arg_extractor_fn: Optional[Any] = None,
        callable_fn: Optional[Any] = None
    ) -> None:
        """
        Registers a compensating undo action definition for a mutating tool.
        arg_extractor_fn: (input_args: Dict[str, Any], output_result: Any) -> Dict[str, Any]
        callable_fn: Optional[Callable[[Dict[str, Any]], Any]] to execute immediately on rollback.
        """
        with self._lock:
            self._compensating_actions[tool_name] = CompensatingActionDef(
                tool_name=tool_name,
                compensating_tool_name=compensating_tool_name,
                arg_extractor_fn=arg_extractor_fn,
                callable_fn=callable_fn
            )

    def record_execution_step(
        self,
        trace_id: str,
        node_id: str,
        tool_name: str,
        input_args: Dict[str, Any],
        output_result: Any,
        timestamp: Optional[float] = None,
        lamport_clock: int = 0,
        branch_id: str = "main",
        execution_seq: Optional[int] = None
    ) -> SagaExecutionEntry:
        """
        Records a successfully executed mutating tool call in the trace's execution ledger.
        """
        with self._lock:
            entry = SagaExecutionEntry(
                node_id=node_id,
                tool_name=tool_name,
                input_args=input_args if isinstance(input_args, dict) else {"arg": input_args},
                output_result=output_result,
                timestamp=timestamp or time.time(),
                lamport_clock=lamport_clock,
                branch_id=branch_id,
                execution_seq=execution_seq if execution_seq is not None else next_execution_seq(),
                status="EXECUTED"
            )
            if trace_id not in self._execution_ledgers:
                self._execution_ledgers[trace_id] = []
            self._execution_ledgers[trace_id].append(entry)
            self._access_times[trace_id] = time.time()
            return entry

    def get_execution_ledger(self, trace_id: str) -> List[SagaExecutionEntry]:
        """Returns the execution ledger for a trace in chronological order."""
        with self._lock:
            return list(self._execution_ledgers.get(trace_id, []))

    def register_state_snapshot(
        self,
        trace_id: str,
        state: Dict[str, Any],
        lamport_clock: int = 0,
        branch_id: str = "main",
        execution_seq: Optional[int] = None,
        is_clean: bool = True
    ) -> StateSnapshotRecord:
        """
        Registers an explicit or automatic checkpoint of the graph state dictionary.
        """
        with self._lock:
            self._prune_if_needed()
            if trace_id not in self._state_snapshots:
                self._state_snapshots[trace_id] = []
            snap_state = copy.deepcopy(state) if isinstance(state, dict) else (dict(state) if hasattr(state, "items") else state)
            seq = execution_seq if execution_seq is not None else next_execution_seq()
            record = StateSnapshotRecord(
                trace_id=trace_id,
                state=snap_state,
                lamport_clock=lamport_clock,
                branch_id=branch_id,
                execution_seq=seq,
                is_clean=is_clean
            )
            self._state_snapshots[trace_id].append(record)
            self._access_times[trace_id] = time.time()
            return record

    def restore_last_clean_snapshot(self, trace_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves and clones the most recent clean state snapshot prior to any taint elevation.
        """
        with self._lock:
            snapshots = self._state_snapshots.get(trace_id, [])
            clean_snaps = [s for s in snapshots if s.is_clean]
            if not clean_snaps:
                return None
            restored = copy.deepcopy(clean_snaps[-1].state)
            self._last_restored_states[trace_id] = copy.deepcopy(restored)
            return restored

    def get_last_restored_state(self, trace_id: str) -> Optional[Dict[str, Any]]:
        """Returns the last state checkpoint restored by Saga rollback."""
        with self._lock:
            if trace_id in self._last_restored_states:
                return copy.deepcopy(self._last_restored_states[trace_id])
            return self.restore_last_clean_snapshot(trace_id)

    def get_state_snapshots(self, trace_id: str) -> List[StateSnapshotRecord]:
        """Returns all recorded state snapshots for the given trace."""
        with self._lock:
            return list(self._state_snapshots.get(trace_id, []))

    def execute_saga_rollback(self, trace_dcpg_id: str) -> List[Dict[str, Any]]:
        """
        Traverses all prior mutating tool calls in trace_dcpg_id in strict reverse
        causality order (descending lamport_clock, descending execution_seq).
        Deduplicates by visited_node_ids for cycle-safe execution.
        Executes each registered compensating undo action, marking each node as ROLLED_BACK.
        Automatically restores the last clean state snapshot if checkpoints were recorded.
        """
        with self._lock:
            ledger = self._execution_ledgers.get(trace_dcpg_id, [])
            rollback_plan: List[Dict[str, Any]] = []
            visited_node_ids: Set[str] = set()

            # Filter unrolled entries and sort by descending (lamport_clock, execution_seq, timestamp)
            unrolled = [e for e in reversed(ledger) if e.status != "ROLLED_BACK"]
            unrolled.sort(
                key=lambda e: (e.lamport_clock, getattr(e, "execution_seq", 0), e.timestamp),
                reverse=True
            )

            for entry in unrolled:
                if entry.node_id in visited_node_ids:
                    continue
                visited_node_ids.add(entry.node_id)

                comp_def = self._compensating_actions.get(entry.tool_name)
                compensating_tool = comp_def.compensating_tool_name if comp_def else f"undo_{entry.tool_name}"

                if comp_def and comp_def.arg_extractor_fn:
                    try:
                        comp_args = comp_def.arg_extractor_fn(entry.input_args, entry.output_result)
                    except Exception:
                        comp_args = dict(entry.input_args)
                else:
                    comp_args = dict(entry.input_args)

                result = None
                if comp_def and comp_def.callable_fn:
                    try:
                        result = comp_def.callable_fn(comp_args)
                    except Exception as ex:
                        result = {"error": str(ex)}
                else:
                    result = "PLANNED"

                entry.status = "ROLLED_BACK"
                entry.compensating_tool = compensating_tool
                entry.rollback_result = result

                # Mark node status in DCPGStore
                node = self.get_node(entry.node_id)
                if node:
                    node.status = "ROLLED_BACK"
                    if node.metadata is None:
                        node.metadata = {}
                    node.metadata["status"] = "ROLLED_BACK"
                    node.metadata["compensating_tool"] = compensating_tool

                # Record compensating edge in DCPGStore
                comp_node_id = f"compensating_{entry.tool_name}_{entry.lamport_clock}_{getattr(entry, 'execution_seq', 0)}"
                self.add_node(
                    trace_id=trace_dcpg_id,
                    node_type="TRANSFORMATION",
                    tool_name=compensating_tool,
                    payload=f"Rollback {entry.tool_name}",
                    is_tainted=False,
                    node_id=comp_node_id,
                    lamport_clock=entry.lamport_clock + 1,
                    branch_id=getattr(entry, "branch_id", "main"),
                    execution_seq=next_execution_seq()
                )
                self.add_edge(
                    trace_id=trace_dcpg_id,
                    source_node_id=comp_node_id,
                    target_node_id=entry.node_id,
                    flow_class="SAGA_ROLLBACK_COMPENSATING",
                    detection_tier="SAGA_ROLLBACK",
                    confidence_score=1.0,
                    edge_type="SAGA_COMPENSATION"
                )

                rollback_plan.append({
                    "node_id": entry.node_id,
                    "original_tool": entry.tool_name,
                    "compensating_tool": compensating_tool,
                    "arguments": comp_args,
                    "status": "ROLLED_BACK",
                    "result": result,
                    "lamport_clock": entry.lamport_clock,
                    "branch_id": getattr(entry, "branch_id", "main"),
                    "execution_seq": getattr(entry, "execution_seq", 0)
                })

            if not rollback_plan:
                # Graph-level fallback: Compensate executed prior nodes in DCPG graph
                trace_nodes = [n for n in self.get_nodes(trace_dcpg_id) if n.status != "ROLLED_BACK" and n.status != "BLOCKED" and n.node_type != "SINK"]
                for p_node in reversed(trace_nodes):
                    if p_node.node_id in visited_node_ids:
                        continue
                    visited_node_ids.add(p_node.node_id)
                    p_node.status = "ROLLED_BACK"
                    comp_node_id = f"compensating_{p_node.tool_name}_{p_node.lamport_clock}_{uuid.uuid4().hex[:6]}"
                    self.add_node(
                        trace_id=trace_dcpg_id,
                        node_type="TRANSFORMATION",
                        tool_name=f"undo_{p_node.tool_name}",
                        payload=f"Compensating Rollback for {p_node.tool_name}",
                        is_tainted=False,
                        node_id=comp_node_id,
                        status="ROLLED_BACK",
                        lamport_clock=p_node.lamport_clock + 1,
                        branch_id=getattr(p_node, "branch_id", "main"),
                        execution_seq=next_execution_seq()
                    )
                    self.add_edge(
                        trace_id=trace_dcpg_id,
                        source_node_id=comp_node_id,
                        target_node_id=p_node.node_id,
                        flow_class="SAGA_ROLLBACK_COMPENSATING",
                        detection_tier="SAGA_ROLLBACK",
                        confidence_score=1.0,
                        edge_type="SAGA_COMPENSATION"
                    )
                    rollback_plan.append({
                        "node_id": p_node.node_id,
                        "original_tool": p_node.tool_name,
                        "compensating_tool": f"undo_{p_node.tool_name}",
                        "arguments": {},
                        "status": "ROLLED_BACK",
                        "result": "PLANNED",
                        "lamport_clock": p_node.lamport_clock,
                        "branch_id": getattr(p_node, "branch_id", "main"),
                        "execution_seq": 0
                    })

            # Automatic State Snapshot Checkpoint Rewind
            restored_state = self.restore_last_clean_snapshot(trace_dcpg_id)
            if restored_state is not None:
                self._last_restored_states[trace_dcpg_id] = copy.deepcopy(restored_state)
                rollback_plan.append({
                    "node_id": f"state_rewind_{trace_dcpg_id}",
                    "original_tool": "GRAPH_STATE",
                    "compensating_tool": "restore_last_clean_snapshot",
                    "arguments": {},
                    "status": "ROLLED_BACK",
                    "result": restored_state,
                    "lamport_clock": 0,
                    "branch_id": "main",
                    "execution_seq": 0
                })

            return rollback_plan


# Canonical Alias & Global Singleton
DCPGStore = InProcessDCPGStore
_global_dcpg_store = InProcessDCPGStore()

def get_dcpg_store() -> InProcessDCPGStore:
    return _global_dcpg_store

def register_compensating_action(
    tool_name: str,
    compensating_tool_name: str,
    arg_extractor_fn: Any,
    callable_fn: Optional[Any] = None
) -> None:
    _global_dcpg_store.register_compensating_action(tool_name, compensating_tool_name, arg_extractor_fn, callable_fn)

def execute_saga_rollback(trace_dcpg_id: str) -> List[Dict[str, Any]]:
    return _global_dcpg_store.execute_saga_rollback(trace_dcpg_id)

def record_execution_step(
    trace_id: str,
    node_id: str,
    tool_name: str,
    input_args: Dict[str, Any],
    output_result: Any,
    timestamp: Optional[float] = None,
    lamport_clock: int = 0,
    branch_id: str = "main",
    execution_seq: Optional[int] = None
) -> SagaExecutionEntry:
    return _global_dcpg_store.record_execution_step(
        trace_id=trace_id,
        node_id=node_id,
        tool_name=tool_name,
        input_args=input_args,
        output_result=output_result,
        timestamp=timestamp,
        lamport_clock=lamport_clock,
        branch_id=branch_id,
        execution_seq=execution_seq
    )

def get_execution_ledger(trace_id: str) -> List[SagaExecutionEntry]:
    return _global_dcpg_store.get_execution_ledger(trace_id)

def register_state_snapshot(
    trace_id: str,
    state: Dict[str, Any],
    lamport_clock: int = 0,
    branch_id: str = "main",
    execution_seq: Optional[int] = None,
    is_clean: bool = True
) -> StateSnapshotRecord:
    return _global_dcpg_store.register_state_snapshot(
        trace_id=trace_id,
        state=state,
        lamport_clock=lamport_clock,
        branch_id=branch_id,
        execution_seq=execution_seq,
        is_clean=is_clean
    )

def restore_last_clean_snapshot(trace_id: str) -> Optional[Dict[str, Any]]:
    return _global_dcpg_store.restore_last_clean_snapshot(trace_id)

def get_last_restored_state(trace_id: str) -> Optional[Dict[str, Any]]:
    return _global_dcpg_store.get_last_restored_state(trace_id)

def get_state_snapshots(trace_id: str) -> List[StateSnapshotRecord]:
    return _global_dcpg_store.get_state_snapshots(trace_id)


# Warm-up Pydantic schema validator & store cache on import (< 0.2ms)
try:
    _ = CausantContextEnvelope(trace_id="__warmup__")
    _global_dcpg_store.add_node("__warmup__", "SOURCE", "__warmup__", "__warmup__", False)
    _global_dcpg_store.clear("__warmup__")
except Exception:
    pass


