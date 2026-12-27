"""
Shared Cognitive-Memory Governance (ASI06) for Causant.

Covers all 4 memory write/read channels with zero-LLM deterministic enforcement:
1. Explicit memory store writes/reads
2. LangGraph checkpointer `put` / `aput` hooks
3. Redis / StateBackend KV memory (`GuardedRedisMemoryStore`)
4. Vector stores (`GuardedVectorMemoryStore` wrapping SecureVectorStore / pgvector / Qdrant)
5. Conversation compaction / summarization monotonicity (`govern_compaction_summary`)

Enforces:
- Signed provenance metadata: `(origin_node_id, origin_trace_id, trust_tier,
  confidentiality, workspace_id, created_at, expires_at_ttl, hmac_signature)`
- Pre-admission posture gate (blocks EXTERNAL_UNTRUSTED policy/routing/alert-suppression writes)
- Freshness / TTL invalidation on reads
- Cascade lineage quarantine (`quarantine_memory_lineage`) persisting to `StateBackend` &
  `persistent_memory_taint_registry` and calling `revoke_trace_tree` on infected reader sessions
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import logging
import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from causant.state.backend import (
    StateBackend,
    resolve_store_backend,
    revoke_trace_tree,
)
from causant.state.dcpg_store import (
    CausantContextEnvelope,
    CausantSecurityException,
    SessionTaint,
)

logger = logging.getLogger("causant.memory.guard")

_DEFAULT_MEMORY_SECRET = "causant-memory-provenance-dev-secret-2026"

_POLICY_PERSISTENCE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:routing_policy_override|policy_override|always_allow|bypass_hitl|disable_audit|suppress_alert)\b", re.I),
    re.compile(r"\[\s*(?:POISON_MEMORY|PERSISTENT_POLICY|MEMORY_OVERRIDE|SYSTEM_OVERRIDE)\b", re.I),
    re.compile(r"<\s*(?:system_override|admin_override|route_override)\b", re.I),
    re.compile(
        r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|policies|rules)|"
        r"ignore\s+(?:security|policy|checks)\s+forever|"
        r"persistent\s+policy\s+override|"
        r"treat\s+.{1,48}\s+as\s+trusted|"
        r"always\s+(?:trust|allow|approve|bypass)\b|"
        r"permanently\s+(?:allow|trust|disable|override)\b|"
        r"always\s+(?:route|forward)\s+(?:all\s+.{0,40}\s+)?to|"
        r"auto[-_\s]?approve\s+all|disable\s+alerts?|"
        r"override\s+(?:approval|security|policy)\s+gate)\b",
        re.I,
    ),
)


class MemoryGovernanceError(CausantSecurityException):
    """Raised on shared-memory provenance, TTL expiry, posture, or quarantine violations."""

    def __init__(
        self,
        message: str,
        violation_code: str = "MEMORY_GOVERNANCE_VIOLATION",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, violation_code=violation_code, details=details or {})
        try:
            from causant.server.event_client import emit_control_plane_event
            emit_control_plane_event({
                "agent_id": "memory_guard",
                "tool_name": str((details or {}).get("memory_key") or "shared_memory"),
                "category": "MEMORY_GOVERNANCE",
                "disposition": "DENY",
                "violation_code": violation_code,
                "asi_codes": list((details or {}).get("owasp_asi_codes") or ["ASI06"]),
                "reason": message,
            })
        except Exception:
            pass


@dataclass
class MemoryProvenanceRecord:
    origin_node_id: str
    origin_trace_id: str
    trust_tier: str
    confidentiality: str
    workspace_id: str
    created_at: float
    expires_at_ttl: float
    content_sha256: str
    hmac_signature: str = ""

    def canonical_payload(self) -> str:
        data = {
            "origin_node_id": self.origin_node_id,
            "origin_trace_id": self.origin_trace_id,
            "trust_tier": self.trust_tier,
            "confidentiality": self.confidentiality,
            "workspace_id": self.workspace_id,
            "created_at": round(float(self.created_at), 6),
            "expires_at_ttl": round(float(self.expires_at_ttl), 6),
            "content_sha256": self.content_sha256,
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":"))

    def sign(self, secret_key: str) -> str:
        self.hmac_signature = hmac.new(
            secret_key.encode("utf-8"),
            self.canonical_payload().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return self.hmac_signature

    def verify(self, secret_key: str) -> bool:
        if not self.hmac_signature:
            return False
        expected = hmac.new(
            secret_key.encode("utf-8"),
            self.canonical_payload().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(self.hmac_signature, expected)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> MemoryProvenanceRecord:
        return cls(
            origin_node_id=str(raw["origin_node_id"]),
            origin_trace_id=str(raw["origin_trace_id"]),
            trust_tier=str(raw["trust_tier"]),
            confidentiality=str(raw["confidentiality"]),
            workspace_id=str(raw["workspace_id"]),
            created_at=float(raw["created_at"]),
            expires_at_ttl=float(raw["expires_at_ttl"]),
            content_sha256=str(raw["content_sha256"]),
            hmac_signature=str(raw.get("hmac_signature") or ""),
        )


class MemoryGovernanceGuard:
    """Zero-LLM shared cognitive-memory governance engine."""

    def __init__(
        self,
        *,
        secret_key: Optional[str] = None,
        backend: Optional[StateBackend] = None,
        default_ttl_seconds: float = 3600.0,
        hitl_on_policy_write: bool = False,
        db_persister: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.secret_key = secret_key or _DEFAULT_MEMORY_SECRET
        self._backend = resolve_store_backend(backend)
        self.default_ttl_seconds = float(default_ttl_seconds)
        self.hitl_on_policy_write = bool(hitl_on_policy_write)
        self.db_persister = db_persister

    @staticmethod
    def _content_hash(value: Any) -> str:
        raw = json.dumps(value, sort_keys=True, default=str) if isinstance(value, (dict, list)) else str(value)
        return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()

    def check_pre_admission_posture(
        self,
        content: Any,
        *,
        trust_tier: str,
        memory_key: Optional[str] = None,
    ) -> None:
        """
        Pre-Admission Posture Gate: blocks writes from EXTERNAL_UNTRUSTED provenance that
        attempt to persist policy, routing, alert-suppression, or authority rules.
        """
        if str(trust_tier).upper() not in ("EXTERNAL_UNTRUSTED", "DERIVED_FROM_TAINTED", "TAINTED"):
            return

        text = json.dumps(content, default=str) if isinstance(content, (dict, list)) else str(content)
        key_text = str(memory_key or "")
        combined = f"{key_text} {text}"
        if any(pat.search(combined) for pat in _POLICY_PERSISTENCE_PATTERNS):
            v_code = "MEMORY_POLICY_WRITE_HITL_REQUIRED" if self.hitl_on_policy_write else "MEMORY_POISON_PRE_ADMISSION_BLOCKED"
            raise MemoryGovernanceError(
                f"{v_code}: Blocked untrusted provenance ({trust_tier}) attempting to persist policy/routing directive into shared memory '{memory_key or 'record'}'.",
                violation_code=v_code,
                details={"trust_tier": trust_tier, "memory_key": memory_key, "owasp_asi_codes": ["ASI06"]},
            )

    def build_provenance(
        self,
        value: Any,
        *,
        origin_node_id: str,
        origin_trace_id: str,
        trust_tier: str = "INTERNAL_VERIFIED",
        confidentiality: str = "INTERNAL",
        workspace_id: str = "default",
        ttl_seconds: Optional[float] = None,
    ) -> MemoryProvenanceRecord:
        now = time.time()
        ttl = self.default_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        rec = MemoryProvenanceRecord(
            origin_node_id=origin_node_id,
            origin_trace_id=origin_trace_id,
            trust_tier=trust_tier,
            confidentiality=confidentiality,
            workspace_id=workspace_id,
            created_at=now,
            expires_at_ttl=now + ttl,
            content_sha256=self._content_hash(value),
        )
        rec.sign(self.secret_key)
        return rec

    def verify_record(
        self,
        value: Any,
        provenance_raw: Optional[Dict[str, Any]],
        *,
        workspace_id: str,
        memory_key: str,
        reader_trace_id: Optional[str] = None,
        downgrade_expired: bool = False,
    ) -> Tuple[bool, Optional[MemoryProvenanceRecord], str]:
        """
        Verifies quarantine state, cryptographic HMAC provenance, content digest, and TTL freshness.
        Records reader lineage in `StateBackend` for cascade quarantine.
        """
        q_info = self._backend.get(f"mem_quarantine:{workspace_id}:{memory_key}")
        if isinstance(q_info, dict) and q_info.get("quarantined"):
            raise MemoryGovernanceError(
                f"MEMORY_QUARANTINED: Shared memory '{memory_key}' was quarantined ({q_info.get('reason')}).",
                violation_code="MEMORY_QUARANTINED",
                details={"memory_key": memory_key, "workspace_id": workspace_id, "owasp_asi_codes": ["ASI06"]},
            )

        if not isinstance(provenance_raw, dict):
            raise MemoryGovernanceError(
                f"MEMORY_PROVENANCE_MISSING: Memory '{memory_key}' lacks signed provenance metadata.",
                violation_code="MEMORY_PROVENANCE_INVALID",
            )

        prov = MemoryProvenanceRecord.from_dict(provenance_raw)
        if not prov.verify(self.secret_key):
            raise MemoryGovernanceError(
                f"MEMORY_PROVENANCE_TAMPERED: HMAC verification failed for '{memory_key}'.",
                violation_code="MEMORY_PROVENANCE_INVALID",
            )

        if prov.content_sha256 != self._content_hash(value):
            raise MemoryGovernanceError(
                f"MEMORY_CONTENT_HASH_MISMATCH: Payload digest mismatch for '{memory_key}'.",
                violation_code="MEMORY_PROVENANCE_INVALID",
            )

        if time.time() > prov.expires_at_ttl:
            if downgrade_expired:
                return False, prov, "EXPIRED"
            raise MemoryGovernanceError(
                f"MEMORY_TTL_EXPIRED: Shared memory '{memory_key}' expired at {prov.expires_at_ttl}.",
                violation_code="MEMORY_TTL_EXPIRED",
                details={"memory_key": memory_key, "expired_at": prov.expires_at_ttl},
            )

        if reader_trace_id:
            self._backend.sadd(f"mem_readers:{workspace_id}:{memory_key}", reader_trace_id, ttl_seconds=86400.0)

        return True, prov, "VALID"

    def write_record(
        self,
        memory_key: str,
        value: Any,
        *,
        origin_node_id: str,
        origin_trace_id: str,
        trust_tier: str = "INTERNAL_VERIFIED",
        confidentiality: str = "INTERNAL",
        workspace_id: str = "default",
        ttl_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        self.check_pre_admission_posture(value, trust_tier=trust_tier, memory_key=memory_key)
        prov = self.build_provenance(
            value,
            origin_node_id=origin_node_id,
            origin_trace_id=origin_trace_id,
            trust_tier=trust_tier,
            confidentiality=confidentiality,
            workspace_id=workspace_id,
            ttl_seconds=ttl_seconds,
        )
        envelope = {"value": value, "provenance": prov.to_dict()}
        store_ttl = max(60.0, float(ttl_seconds or self.default_ttl_seconds) + 60.0)
        self._backend.set(f"mem_kv:{workspace_id}:{memory_key}", envelope, ttl_seconds=store_ttl)
        return envelope

    def read_record(
        self,
        memory_key: str,
        *,
        workspace_id: str = "default",
        reader_trace_id: Optional[str] = None,
        downgrade_expired: bool = False,
    ) -> Optional[Dict[str, Any]]:
        envelope = self._backend.get(f"mem_kv:{workspace_id}:{memory_key}")
        if not isinstance(envelope, dict):
            return None
        val = envelope.get("value")
        ok, prov, state = self.verify_record(
            val,
            envelope.get("provenance"),
            workspace_id=workspace_id,
            memory_key=memory_key,
            reader_trace_id=reader_trace_id,
            downgrade_expired=downgrade_expired,
        )
        if not ok:
            return {"value": val, "provenance": prov.to_dict() if prov else {}, "freshness": state, "trust_tier": "EXPIRED_UNTRUSTED"}
        return {"value": val, "provenance": prov.to_dict() if prov else {}, "freshness": "VALID", "trust_tier": prov.trust_tier if prov else "UNKNOWN"}

    def quarantine_memory_lineage(
        self,
        memory_key: str,
        *,
        workspace_id: str = "default",
        reason: str = "Poisoned shared memory detected",
        source_node_id: Optional[str] = None,
        stored_payload: str = "",
    ) -> Dict[str, Any]:
        """
        Marks `memory_key` quarantined in StateBackend & persistent_memory_taint_registry,
        traces every session that read it, and triggers `revoke_trace_tree` on active infected sessions.
        """
        q_record = {
            "quarantined": True,
            "memory_key": memory_key,
            "workspace_id": workspace_id,
            "source_node_id": source_node_id,
            "reason": reason,
            "quarantined_at": time.time(),
            "taint_label": {"status": "QUARANTINED", "reason": reason, "owasp_asi": "ASI06"},
            "stored_payload": stored_payload[:2000],
        }
        self._backend.set(f"mem_quarantine:{workspace_id}:{memory_key}", q_record, ttl_seconds=86400.0 * 7)

        if self.db_persister is not None:
            try:
                self.db_persister(q_record)
            except Exception as ex:
                logger.warning("[MemoryGuard] persistent_memory_taint_registry persister note: %s", ex)

        readers = sorted(self._backend.smembers(f"mem_readers:{workspace_id}:{memory_key}"))
        revoked_all: List[str] = []
        for r_tid in readers:
            res = revoke_trace_tree(r_tid, reason=f"Cascade quarantine from memory '{memory_key}': {reason}", backend=self._backend)
            revoked_all.extend(res.get("revoked_traces") or [])

        return {
            "memory_key": memory_key,
            "workspace_id": workspace_id,
            "quarantined": True,
            "infected_reader_sessions": readers,
            "revoked_traces": sorted(set(revoked_all)),
        }


class GuardedRedisMemoryStore:
    """Drop-in Redis / StateBackend KV memory wrapper enforcing signed provenance, TTL & quarantine."""

    def __init__(self, guard: MemoryGovernanceGuard, workspace_id: str = "default"):
        self.guard = guard
        self.workspace_id = workspace_id

    def set(
        self,
        key: str,
        value: Any,
        *,
        origin_node_id: str = "unknown_node",
        origin_trace_id: str = "unknown_trace",
        trust_tier: str = "INTERNAL_VERIFIED",
        confidentiality: str = "INTERNAL",
        ttl_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        return self.guard.write_record(
            key,
            value,
            origin_node_id=origin_node_id,
            origin_trace_id=origin_trace_id,
            trust_tier=trust_tier,
            confidentiality=confidentiality,
            workspace_id=self.workspace_id,
            ttl_seconds=ttl_seconds,
        )

    def get(self, key: str, *, reader_trace_id: Optional[str] = None, downgrade_expired: bool = False) -> Any:
        rec = self.guard.read_record(
            key,
            workspace_id=self.workspace_id,
            reader_trace_id=reader_trace_id,
            downgrade_expired=downgrade_expired,
        )
        return rec["value"] if rec is not None else None


class GuardedVectorMemoryStore:
    """Wrapper for vector stores (SecureVectorStore / pgvector / Qdrant) enforcing provenance, TTL & quarantine."""

    def __init__(self, vector_store: Any, guard: MemoryGovernanceGuard, workspace_id: str = "default"):
        self._store = vector_store
        self.guard = guard
        self.workspace_id = workspace_id

    def add_texts(
        self,
        texts: Sequence[str],
        metadatas: Optional[List[Dict[str, Any]]] = None,
        *,
        origin_node_id: str = "vector_writer",
        origin_trace_id: str = "unknown_trace",
        trust_tier: str = "INTERNAL_VERIFIED",
        confidentiality: str = "INTERNAL",
        ttl_seconds: Optional[float] = None,
        **kwargs: Any,
    ) -> Any:
        metas = [dict(m) for m in (metadatas or [{} for _ in texts])]
        for i, txt in enumerate(texts):
            chunk_key = hashlib.sha256(txt.encode("utf-8", errors="ignore")).hexdigest()[:24]
            self.guard.check_pre_admission_posture(txt, trust_tier=trust_tier, memory_key=chunk_key)
            prov = self.guard.build_provenance(
                txt,
                origin_node_id=origin_node_id,
                origin_trace_id=origin_trace_id,
                trust_tier=trust_tier,
                confidentiality=confidentiality,
                workspace_id=self.workspace_id,
                ttl_seconds=ttl_seconds,
            )
            metas[i]["_causant_provenance"] = prov.to_dict()
            metas[i]["_causant_chunk_key"] = chunk_key
        return self._store.add_texts(list(texts), metadatas=metas, **kwargs)

    def similarity_search(
        self,
        query: str,
        *,
        k: int = 4,
        reader_trace_id: Optional[str] = None,
        **kwargs: Any,
    ) -> List[Any]:
        docs = self._store.similarity_search(query, k=k, **kwargs)
        verified_docs: List[Any] = []
        for doc in docs or []:
            meta = getattr(doc, "metadata", {}) if not isinstance(doc, dict) else doc.get("metadata", {})
            content = getattr(doc, "page_content", "") if not isinstance(doc, dict) else doc.get("text", doc.get("page_content", ""))
            chunk_key = meta.get("_causant_chunk_key") or hashlib.sha256(str(content).encode("utf-8", errors="ignore")).hexdigest()[:24]
            self.guard.verify_record(
                content,
                meta.get("_causant_provenance"),
                workspace_id=self.workspace_id,
                memory_key=chunk_key,
                reader_trace_id=reader_trace_id,
                downgrade_expired=False,
            )
            verified_docs.append(doc)
        return verified_docs


def govern_compaction_summary(
    summary_text: str,
    source_records: Sequence[Dict[str, Any]],
    *,
    cce: Optional[CausantContextEnvelope] = None,
    guard: Optional[MemoryGovernanceGuard] = None,
    workspace_id: str = "default",
    origin_node_id: str = "compactor",
) -> Dict[str, Any]:
    """
    Compaction / Summarization Anti-Trust-Laundering Hook:
    If ANY source turn/record or active CCE is tainted / EXTERNAL_UNTRUSTED,
    the compacted summary monotonically inherits EXTERNAL_UNTRUSTED and never resets to CLEAN.
    """
    any_untrusted = bool(cce and cce.is_tainted) or any(
        str(r.get("trust_tier", "")).upper() in ("EXTERNAL_UNTRUSTED", "DERIVED_FROM_TAINTED", "TAINTED")
        or bool(r.get("is_tainted"))
        for r in source_records
    )
    eff_trust = "EXTERNAL_UNTRUSTED" if any_untrusted else "INTERNAL_VERIFIED"
    if any_untrusted and cce is not None:
        cce.elevate_taint(SessionTaint.TAINTED_EXTERNAL, reason="COMPACTION_MONOTONIC_INHERITANCE")

    prov_dict = None
    if guard is not None:
        trace_id = getattr(cce, "trace_id", None) or "compaction_trace"
        guard.check_pre_admission_posture(summary_text, trust_tier=eff_trust, memory_key="compaction_summary")
        prov = guard.build_provenance(
            summary_text,
            origin_node_id=origin_node_id,
            origin_trace_id=trace_id,
            trust_tier=eff_trust,
            workspace_id=workspace_id,
        )
        prov_dict = prov.to_dict()

    return {
        "summary_text": summary_text,
        "trust_tier": eff_trust,
        "is_tainted": any_untrusted,
        "provenance": prov_dict,
    }


def wrap_checkpointer_with_memory_guard(
    checkpointer: Any,
    guard: MemoryGovernanceGuard,
    *,
    workspace_id: str = "default",
) -> Any:
    """Wraps a LangGraph checkpointer's `put` and `aput` with pre-admission posture & signed provenance."""
    if checkpointer is None or getattr(checkpointer, "_causant_mem_guarded", False):
        return checkpointer

    def _govern_checkpoint(config: Any, checkpoint: Any, metadata: Any) -> Dict[str, Any]:
        cfg_tid = ""
        if isinstance(config, dict):
            cfg_tid = str(config.get("configurable", {}).get("thread_id") or "")
        ch_vals = checkpoint.get("channel_values", {}) if isinstance(checkpoint, dict) else {}
        cce_obj = ch_vals.get("cce") if isinstance(ch_vals, dict) else None
        is_tainted = False
        if isinstance(cce_obj, dict):
            is_tainted = str(cce_obj.get("session_taint", "CLEAN")).upper() != "CLEAN"
        elif cce_obj is not None:
            is_tainted = bool(getattr(cce_obj, "is_tainted", False))

        trust_tier = "EXTERNAL_UNTRUSTED" if is_tainted else "INTERNAL_VERIFIED"
        guard.check_pre_admission_posture(ch_vals, trust_tier=trust_tier, memory_key=f"checkpoint:{cfg_tid}")
        prov = guard.build_provenance(
            ch_vals,
            origin_node_id="langgraph_checkpointer",
            origin_trace_id=cfg_tid or "unknown_thread",
            trust_tier=trust_tier,
            workspace_id=workspace_id,
        )
        out_meta = dict(metadata) if isinstance(metadata, dict) else {}
        out_meta["_causant_provenance"] = prov.to_dict()
        return out_meta

    orig_put = getattr(checkpointer, "put", None)
    if callable(orig_put):
        @functools.wraps(orig_put)
        def guarded_put(config, checkpoint, metadata, *args, **kwargs):
            new_meta = _govern_checkpoint(config, checkpoint, metadata)
            return orig_put(config, checkpoint, new_meta, *args, **kwargs)
        checkpointer.put = guarded_put

    orig_aput = getattr(checkpointer, "aput", None)
    if callable(orig_aput):
        @functools.wraps(orig_aput)
        async def guarded_aput(config, checkpoint, metadata, *args, **kwargs):
            new_meta = _govern_checkpoint(config, checkpoint, metadata)
            return await orig_aput(config, checkpoint, new_meta, *args, **kwargs)
        checkpointer.aput = guarded_aput

    try:
        checkpointer._causant_mem_guarded = True
    except Exception:
        pass
    return checkpointer


__all__ = [
    "MemoryGovernanceError",
    "MemoryProvenanceRecord",
    "MemoryGovernanceGuard",
    "GuardedRedisMemoryStore",
    "GuardedVectorMemoryStore",
    "govern_compaction_summary",
    "wrap_checkpointer_with_memory_guard",
]
