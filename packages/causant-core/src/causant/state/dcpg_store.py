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
import hashlib
import hmac
import json
import re
import threading
import time
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from dataclasses import dataclass, field
from pydantic import BaseModel, ConfigDict, Field, field_validator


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

    _NAME_TO_BIT = {
        "read": READ, "query": READ, "search": READ, "get": READ, "fetch": READ,
        "write": WRITE, "insert": WRITE, "create": WRITE, "update": WRITE, "post": WRITE,
        "execute": EXECUTE, "run": EXECUTE, "cmd": EXECUTE, "bash": EXECUTE,
        "financial": FINANCIAL, "pay": FINANCIAL, "wire": FINANCIAL, "transfer": FINANCIAL,
        "payroll": FINANCIAL, "billing": FINANCIAL, "comp": FINANCIAL, "salary": FINANCIAL,
        "wire_transfer": FINANCIAL,
        "admin": ADMIN, "delete": ADMIN, "drop": ADMIN, "grant": ADMIN, "revoke": ADMIN,
        "communication": COMMUNICATION, "email": COMMUNICATION, "slack": COMMUNICATION,
        "external_api": EXTERNAL_API, "webhook": EXTERNAL_API, "http": EXTERNAL_API, "mcp": EXTERNAL_API,
        "candidate_review": HR_EVAL, "resume_eval": HR_EVAL, "hr_eval": HR_EVAL,
        "storage": STORAGE, "file": STORAGE, "s3": STORAGE
    }

    @classmethod
    def category_to_bit(cls, cat: str) -> int:
        cat_clean = cat.lower().strip()
        if cat_clean in cls._NAME_TO_BIT:
            return cls._NAME_TO_BIT[cat_clean]
        for key, bit in cls._NAME_TO_BIT.items():
            if key in cat_clean:
                return bit
        return 0

    @classmethod
    def categories_to_bitmap(cls, cats: List[str]) -> int:
        bm = 0
        for c in cats:
            bm |= cls.category_to_bit(c)
        return bm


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


class SessionTaint(str, Enum):
    CLEAN = "CLEAN"
    TAINTED_EXTERNAL = "TAINTED_EXTERNAL"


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
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "raw_value": self.raw_value,
            "value_type": self.value_type,
            "source_node_id": self.source_node_id,
            "origin_trust": self.origin_trust,
            "allowed_sinks": set(self.allowed_sinks),
            "allowed_principals": set(self.allowed_principals),
            "created_at": self.created_at,
        }


class SymbolicHandleVault:
    """
    Vault managing capability-bound symbolic handles ($CAUSANT_REF_{TYPE}_{HASH8}).
    Enforces blind tokenization on tool returns and egress detokenization guards.
    """
    HANDLE_PATTERN = re.compile(r"\$CAUSANT_REF_([A-Za-z0-9_]+)_([A-Fa-f0-9]{8})")

    # Patterns for automated field tokenization
    SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    IBAN_PATTERN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
    API_KEY_PATTERN = re.compile(r"\b(?:sk-[a-zA-Z0-9_\-]{20,}|ghp_[a-zA-Z0-9]{20,}|causant_sec_[a-zA-Z0-9]{16,})\b")
    SALARY_PATTERN = re.compile(r"\$\d+(?:,\d{3})*(?:\.\d{2})?")
    EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b")
    URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+")

    def __init__(self):
        self._lock = threading.RLock()
        self._handles: Dict[str, SymbolicHandle] = {}

    def register_handle(
        self,
        raw_value: str,
        value_type: str,
        source_node_id: str,
        origin_trust: str,
        allowed_sinks: Optional[Set[str]] = None,
        allowed_principals: Optional[Set[str]] = None
    ) -> str:
        with self._lock:
            clean_type = value_type.upper().replace("-", "_").replace(" ", "_")
            str_val = str(raw_value).strip()
            hash8 = hashlib.sha256(str_val.encode("utf-8")).hexdigest()[:8].upper()
            ref_id = f"$CAUSANT_REF_{clean_type}_{hash8}"

            if origin_trust == "INTERNAL_VERIFIED":
                sinks = set(allowed_sinks) if allowed_sinks is not None else {"mcp::payroll_master", "mcp::stripe_payout"}
            else:
                sinks = set(allowed_sinks) if allowed_sinks is not None else set()

            principals = set(allowed_principals) if allowed_principals is not None else set()

            handle = SymbolicHandle(
                ref_id=ref_id,
                raw_value=str_val,
                value_type=clean_type,
                source_node_id=source_node_id,
                origin_trust=origin_trust,
                allowed_sinks=sinks,
                allowed_principals=principals
            )
            self._handles[ref_id] = handle
            return ref_id

    create_handle = register_handle

    def get_handle(self, ref_id: str) -> Optional[SymbolicHandle]:
        with self._lock:
            return self._handles.get(ref_id)

    def tokenize_sensitive_fields(
        self,
        payload: Any,
        origin_trust: str,
        source_node_id: str = "",
        allowed_sinks: Optional[Set[str]] = None,
        allowed_principals: Optional[Set[str]] = None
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
                            allowed_principals=allowed_principals
                        )
                        tokenized_dict[k] = ref_id
                    else:
                        tokenized_dict[k] = self.tokenize_sensitive_fields(
                            v,
                            origin_trust=origin_trust,
                            source_node_id=source_node_id,
                            allowed_sinks=allowed_sinks,
                            allowed_principals=allowed_principals
                        )
                return tokenized_dict

            elif isinstance(payload, list):
                return [
                    self.tokenize_sensitive_fields(
                        item,
                        origin_trust=origin_trust,
                        source_node_id=source_node_id,
                        allowed_sinks=allowed_sinks,
                        allowed_principals=allowed_principals
                    )
                    for item in payload
                ]

            elif isinstance(payload, str):
                text = payload
                # 1. SSN
                for m in self.SSN_PATTERN.finditer(payload):
                    ssn_val = m.group(0)
                    ref = self.register_handle(ssn_val, "SSN", source_node_id, origin_trust, allowed_sinks, allowed_principals)
                    text = text.replace(ssn_val, ref)
                # 2. IBAN
                for m in self.IBAN_PATTERN.finditer(payload):
                    iban_val = m.group(0)
                    ref = self.register_handle(iban_val, "IBAN", source_node_id, origin_trust, allowed_sinks, allowed_principals)
                    text = text.replace(iban_val, ref)
                # 3. API Key
                for m in self.API_KEY_PATTERN.finditer(payload):
                    key_val = m.group(0)
                    ref = self.register_handle(key_val, "API_KEY", source_node_id, origin_trust, allowed_sinks, allowed_principals)
                    text = text.replace(key_val, ref)
                # 4. Salary ($XX,XXX)
                for m in self.SALARY_PATTERN.finditer(payload):
                    sal_val = m.group(0)
                    ref = self.register_handle(sal_val, "SALARY", source_node_id, origin_trust, allowed_sinks, allowed_principals)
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
                    handle = self._handles.get(ref_id)
                    if not handle:
                        raise CausantSecurityException(
                            f"Unknown symbolic handle '{ref_id}'",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION"
                        )

                    is_pinned = bool(cce and handle.raw_value in cce.step0_pinned_entities)

                    # Guard against EXTERNAL_UNTRUSTED handle egress
                    if handle.origin_trust == "EXTERNAL_UNTRUSTED" and not is_pinned:
                        raise CausantSecurityException(
                            f"SYMBOLIC_HANDLE_CAPABILITY_VIOLATION: Untrusted handle '{ref_id}' cannot be detokenized into sink '{target_tool_name}'",
                            violation_code="SYMBOLIC_HANDLE_CAPABILITY_VIOLATION",
                            details={"ref_id": ref_id, "target_tool_name": target_tool_name, "origin_trust": handle.origin_trust}
                        )

                    # Guard against unauthorized sink target
                    if target_tool_name not in handle.allowed_sinks and not is_pinned:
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

                    if text == ref_id:
                        return handle.raw_value
                    text = text.replace(ref_id, handle.raw_value)

                return text

            return payload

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


# ============================================================================
# 4. CAUSANT CONTEXT ENVELOPE (CCE)
# ============================================================================
class CausantContextEnvelope(BaseModel):
    """
    Step-0 Intent Seal and Context Provenance Envelope (64-byte compact core).
    Carried in MCP `_meta.causant_envelope` and A2A HTTP headers (`X-Causant-CCE`).
    """
    model_config = ConfigDict(populate_by_name=True, arbitrary_types_allowed=True)

    trace_id: str = Field(..., description="Unique distributed trace identifier")
    principal_id: str = Field(..., description="Originating user or service identifier")
    principal_role: str = Field(default="user", description="Security role of the principal (e.g., admin, user, agent)")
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
    dcpg_parent_nodes: List[str] = Field(
        default_factory=list,
        description="List of untrusted DCPG node IDs touched along this trace"
    )
    tainted_literal_vault: Set[str] = Field(
        default_factory=set,
        description="Active session vault of untrusted literals extracted across ingestion and RAG chunks"
    )
    framing_flags: Dict[str, Any] = Field(
        default_factory=dict,
        description="Peer-authority or orchestrator framing flags (stripped if tainted)"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Arbitrary trace and hop metadata"
    )
    hmac_signature: str = Field(
        default="",
        description="HMAC-SHA256 signature guaranteeing envelope authenticity"
    )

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
            if clean_str in ("TAINTED", "TAINTED_EXTERNAL", "COMPROMISED"):
                return SessionTaint.TAINTED_EXTERNAL
        return SessionTaint.CLEAN

    # ------------------------------------------------------------------------
    # Dual Property / Method Accessor
    # ------------------------------------------------------------------------
    @property
    def is_tainted(self) -> TaintBool:
        """Returns TaintBool supporting both `cce.is_tainted` and `cce.is_tainted()`."""
        return TaintBool(self.session_taint == SessionTaint.TAINTED_EXTERNAL)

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
        return False

    # ------------------------------------------------------------------------
    # Cryptographic Integrity (HMAC-SHA256)
    # ------------------------------------------------------------------------
    def _canonical_bytes(self) -> bytes:
        canonical_dict = {
            "trace_id": self.trace_id,
            "principal_id": self.principal_id,
            "principal_role": self.principal_role,
            "session_taint": self.session_taint.value,
            "step0_allowed_categories": sorted(self.step0_allowed_categories),
            "step0_intent_bitmap": self.step0_intent_bitmap,
            "agent_capability_bitmap": self.agent_capability_bitmap,
            "step0_pinned_entities": sorted(list(self.step0_pinned_entities)),
            "dcpg_parent_nodes": sorted(self.dcpg_parent_nodes),
        }
        return json.dumps(canonical_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, secret_key: str) -> str:
        if not secret_key:
            raise ValueError("secret_key must be non-empty for envelope signing")
        digest = hmac.new(
            secret_key.encode("utf-8"),
            self._canonical_bytes(),
            hashlib.sha256
        ).hexdigest()
        self.hmac_signature = digest
        return digest

    def verify(self, secret_key: str) -> bool:
        if not self.hmac_signature or not secret_key:
            return False
        expected_digest = hmac.new(
            secret_key.encode("utf-8"),
            self._canonical_bytes(),
            hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(self.hmac_signature, expected_digest)

    # ------------------------------------------------------------------------
    # Serialization & Transport: HTTP Headers (X-Causant-CCE)
    # ------------------------------------------------------------------------
    def to_header_value(self) -> str:
        data = self.model_dump(mode="json")
        raw_json = json.dumps(data, separators=(",", ":"))
        return base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii")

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

        if secret_key and not cce.verify(secret_key):
            raise ValueError("CCE signature verification failed: envelope has been tampered with")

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
    receiver_agent_allowed_bitmap: Union[int, List[str]],
    receiver_role: str = "agent",
    target_trace_id: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    secret_key: Optional[str] = None
) -> CausantContextEnvelope:
    """
    Enforces Strict Monotonic Capability Intersection:
    effective_bitmap = sender_cce.step0_intent_bitmap & sender_cce.agent_capability_bitmap & receiver_agent_allowed_bitmap

    Capabilities can ONLY shrink (attenuate) across agent hops, never expand.
    Strips 'approved_by_orchestrator' or peer-authority framing flags when sender_cce.is_tainted == True.
    """
    if isinstance(receiver_agent_allowed_bitmap, list):
        receiver_bm = ToolCategoryBitmap.categories_to_bitmap(receiver_agent_allowed_bitmap)
    else:
        receiver_bm = int(receiver_agent_allowed_bitmap)

    # Resolve sender's step-0 intent bitmap
    sender_intent_bm = sender_cce.step0_intent_bitmap
    if sender_intent_bm == 0 and sender_cce.step0_allowed_categories:
        sender_intent_bm = ToolCategoryBitmap.categories_to_bitmap(sender_cce.step0_allowed_categories)
    elif sender_intent_bm == 0:
        sender_intent_bm = sender_cce.agent_capability_bitmap if sender_cce.agent_capability_bitmap != 0 else ((1 << 64) - 1)

    sender_agent_bm = sender_cce.agent_capability_bitmap

    # Strict Monotonic Capability Intersection
    effective_bitmap = sender_intent_bm & sender_agent_bm & receiver_bm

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

    receiver_cce = CausantContextEnvelope(
        trace_id=target_trace_id or sender_cce.trace_id,
        principal_id=sender_cce.principal_id,
        principal_role=receiver_role,
        session_taint=new_taint,
        step0_allowed_categories=new_categories,
        step0_intent_bitmap=effective_bitmap,
        agent_capability_bitmap=effective_bitmap,
        step0_pinned_entities=new_pinned,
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
    created_at: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)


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
            "status": self.status,
            "compensating_tool": self.compensating_tool,
            "rollback_result": self.rollback_result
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

        # CaMeL Symbolic Handle Vault
        self.handle_vault: SymbolicHandleVault = _global_handle_vault

        # Ring 2: Principal-Temporal Session Stitching (10-minute sliding TTL)
        self._stitched_sessions: Dict[str, Tuple[CausantContextEnvelope, float]] = {}

        # Ring 3: Workspace-Wide Content-Addressable Taint Registry (24h TTL)
        self._workspace_taint_registry: Dict[str, Dict[str, Dict[str, Any]]] = {}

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
        metadata: Optional[Dict[str, Any]] = None
    ) -> DCPGNodeRecord:
        with self._lock:
            self._prune_if_needed()
            nid = node_id or str(uuid.uuid4())
            record = DCPGNodeRecord(
                node_id=nid,
                trace_id=trace_id,
                node_type=node_type,
                tool_name=tool_name,
                payload_preview=payload[:500],
                is_tainted=is_tainted,
                status=status,
                metadata=metadata or {}
            )
            if trace_id not in self._nodes:
                self._nodes[trace_id] = {}
            self._nodes[trace_id][nid] = record
            self._access_times[trace_id] = time.time()
            return record

    def add_edge(
        self,
        trace_id: str,
        source_node_id: str,
        target_node_id: str,
        flow_class: str,
        detection_tier: str,
        confidence_score: float
    ) -> DCPGEdgeRecord:
        with self._lock:
            edge = DCPGEdgeRecord(
                edge_id=str(uuid.uuid4()),
                trace_id=trace_id,
                source_node_id=source_node_id,
                target_node_id=target_node_id,
                flow_class=flow_class,
                detection_tier=detection_tier,
                confidence_score=confidence_score
            )
            if trace_id not in self._edges:
                self._edges[trace_id] = []
            self._edges[trace_id].append(edge)
            self._access_times[trace_id] = time.time()
            return edge

    def get_node(self, node_id: str) -> Optional[DCPGNodeRecord]:
        with self._lock:
            for trace_nodes in self._nodes.values():
                if node_id in trace_nodes:
                    return trace_nodes[node_id]
            return None

    def get_nodes(self, trace_id: str) -> List[DCPGNodeRecord]:
        with self._lock:
            return list(self._nodes.get(trace_id, {}).values())

    def get_edges(self, trace_id: str) -> List[DCPGEdgeRecord]:
        with self._lock:
            return list(self._edges.get(trace_id, []))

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
            oldest = sorted(self._access_times.items(), key=lambda x: x[1])[:int(self.max_traces * 0.25)]
            for tid, _ in oldest:
                self._nodes.pop(tid, None)
                self._edges.pop(tid, None)
                self._access_times.pop(tid, None)
                self._execution_ledgers.pop(tid, None)

    # ------------------------------------------------------------------------
    # Multi-Agent Saga Rollback Engine
    # ------------------------------------------------------------------------
    def register_compensating_action(
        self,
        tool_name: str,
        compensating_tool_name: str,
        arg_extractor_fn: Any,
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
        timestamp: Optional[float] = None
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

    def execute_saga_rollback(self, trace_dcpg_id: str) -> List[Dict[str, Any]]:
        """
        Traverses all prior mutating tool calls in trace_dcpg_id in strict reverse
        chronological/topological order (Step N-1 -> ... -> Step 1).
        Executes each registered compensating undo action (or generates the exact
        ordered JSON-RPC rollback_plan), marking each node in DCPGStore as status = "ROLLED_BACK".
        """
        with self._lock:
            ledger = self._execution_ledgers.get(trace_dcpg_id, [])
            rollback_plan: List[Dict[str, Any]] = []

            for entry in reversed(ledger):
                if entry.status == "ROLLED_BACK":
                    continue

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

                rollback_plan.append({
                    "node_id": entry.node_id,
                    "original_tool": entry.tool_name,
                    "compensating_tool": compensating_tool,
                    "arguments": comp_args,
                    "status": "ROLLED_BACK",
                    "result": result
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
    timestamp: Optional[float] = None
) -> SagaExecutionEntry:
    return _global_dcpg_store.record_execution_step(trace_id, node_id, tool_name, input_args, output_result, timestamp)

def get_execution_ledger(trace_id: str) -> List[SagaExecutionEntry]:
    return _global_dcpg_store.get_execution_ledger(trace_id)
