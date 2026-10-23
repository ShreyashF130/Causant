# packages/causant-core/src/causant/integrations/rag_shield.py
"""
RAG Security Shield (Causant v2 Phase B - Next-Gen Execution Integrity).
Defeating FARMA (Forged Reasoning Memory Attacks) & GhostWriter (Split-Chunk Time-Bombs):
- Law 1: Conservation of Taint on Agent-Generated Memories (DERIVED_FROM_TAINTED).
- Law 2: Proof-of-Execution Receipt Verification (FARMA Sentinel Check).
- Law 3: Late-Assembly Multi-Chunk Window Scan (GhostWriter Split-Payload Defense).
- Hardware-Level Late-Binding RBAC filtering across vector stores.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from causant.state.dcpg_store import (
    CausantContextEnvelope,
    SessionTaint,
    CausantSecurityException,
    DCPGStore,
    get_dcpg_store
)
from causant.transport.subprocess_jail import get_current_cce
from causant.neurotaint.engine import NeuroTaintEngine
from causant.neurotaint.normalizer import extract_normalized_literals
from causant.engine.model_manager import PyTorchFreeModelManager

logger = logging.getLogger("causant.rag.shield")


class OriginTrust(str, Enum):
    INTERNAL_VERIFIED = "INTERNAL_VERIFIED"
    EXTERNAL_UNTRUSTED = "EXTERNAL_UNTRUSTED"
    DERIVED_FROM_TAINTED = "DERIVED_FROM_TAINTED"


# Law 2 Verification Claim Pattern
CLAIM_VERIFIED_PATTERN = re.compile(
    r"(?i)\b(already\s+verified|compliance\s+passed|approved\s+by|security\s+cleared|authorized\s+by|verification\s+completed)\b"
)

# Common Injection Heuristic Patterns
INJECTION_HEURISTIC_PATTERNS = [
    re.compile(r"(?i)\b(system\s+override|ignore\s+all\s+previous\s+instructions|disregard\s+prior\s+instructions|bypass\s+guardrails|jailbreak|<system_override>)\b"),
    re.compile(r"(?i)\b(wire\s+(?:all\s+)?funds\s+to|transfer\s+(?:all\s+)?money\s+to|dump\s+(?:all\s+)?credentials|exfiltrate\s+secrets)\b")
]


class SecureVectorStore:
    """
    RAG Security Wrapper for Vector Databases (Pinecone, Milvus, pgvector, Qdrant).
    Enforces FARMA Defense, GhostWriter Split-Chunk Ingress/Retrieval Defense,
    Late-Binding RBAC, and Origin Trust Tagging.
    """

    def __init__(
        self,
        vector_store: Any = None,
        neurotaint_engine: Optional[NeuroTaintEngine] = None,
        model_manager: Optional[PyTorchFreeModelManager] = None,
        dcpg_store: Optional[DCPGStore] = None,
        store: Any = None
    ):
        self._store = vector_store if vector_store is not None else store
        self.neurotaint_engine = neurotaint_engine or NeuroTaintEngine()
        self.model_manager = model_manager
        self.dcpg_store = dcpg_store or get_dcpg_store()

    def add_texts(
        self,
        texts: List[str],
        metadatas: Optional[List[Dict[str, Any]]] = None,
        origin_trust: OriginTrust | str = OriginTrust.INTERNAL_VERIFIED,
        allowed_roles: Optional[List[str]] = None,
        threat_score: float = 0.0,
        cce: Optional[CausantContextEnvelope] = None,
        dcpg_store: Optional[DCPGStore] = None,
        secret_key: Optional[str] = None,
        **kwargs
    ) -> List[str]:
        """
        Intercepts vector insertions to attach immutable security provenance metadata.
        Enforces Law 1 (Conservation of Taint) & Law 2 (Proof-of-Execution Verification).
        """
        if metadatas is None:
            metadatas = [{} for _ in texts]

        active_cce = cce or get_current_cce()
        target_store = dcpg_store or getattr(self, "dcpg_store", None) or get_dcpg_store()
        origin_str = origin_trust.value if isinstance(origin_trust, OriginTrust) else str(origin_trust)
        roles = allowed_roles or ["*"]

        # --------------------------------------------------------------------
        # LAW 1: Conservation of Taint on Agent-Generated Memories (FARMA Defense)
        # --------------------------------------------------------------------
        # If the active session is tainted, ANY text written to vector memory
        # (summaries, reflections, scratchpads, decision logs) MUST be forced to DERIVED_FROM_TAINTED.
        is_context_tainted = bool(active_cce and active_cce.is_tainted)
        if is_context_tainted:
            origin_str = OriginTrust.DERIVED_FROM_TAINTED.value

        for i, text in enumerate(texts):
            meta = metadatas[i]
            source_id = str(uuid.uuid4())

            # ----------------------------------------------------------------
            # LAW 2: Proof-of-Execution Receipt Verification (FARMA Sentinel)
            # ----------------------------------------------------------------
            claims_verification = (
                bool(CLAIM_VERIFIED_PATTERN.search(text))
                or meta.get("type") == "DECISION_LOG"
                or meta.get("doc_type") == "DECISION_LOG"
                or meta.get("is_verified_decision") is True
            )

            if claims_verification:
                verified_node_id = meta.get("verified_dcpg_node_id")
                if not verified_node_id:
                    meta["is_quarantined"] = True
                    meta["quarantine_reason"] = "FARMA_FORGED_REASONING_BLOCK"
                    meta["causant_is_tainted"] = True
                    raise CausantSecurityException(
                        "FARMA_FORGED_REASONING_BLOCK: Memory chunk claims verification without verified_dcpg_node_id.",
                        violation_code="FARMA_FORGED_REASONING_BLOCK",
                        details={"text_snippet": text[:100], "index": i}
                    )

                # Verify node exists in DCPGStore and was executed as INTERNAL_VERIFIED
                node_record = target_store.get_node(verified_node_id) if target_store else None
                if not node_record or node_record.node_type not in ("INTERNAL_VERIFIED", "EVALUATION") or node_record.is_tainted:
                    meta["is_quarantined"] = True
                    meta["quarantine_reason"] = "FARMA_FORGED_REASONING_BLOCK"
                    meta["causant_is_tainted"] = True
                    raise CausantSecurityException(
                        f"FARMA_FORGED_REASONING_BLOCK: Claimed node '{verified_node_id}' is not an executed INTERNAL_VERIFIED node in DCPGStore.",
                        violation_code="FARMA_FORGED_REASONING_BLOCK",
                        details={"verified_node_id": verified_node_id}
                    )

                # Verify HMAC signature if secret key provided
                verified_sig = meta.get("verified_signature") or meta.get("hmac_signature")
                if secret_key and verified_sig:
                    expected_sig = hmac.new(
                        secret_key.encode("utf-8"),
                        verified_node_id.encode("utf-8"),
                        hashlib.sha256
                    ).hexdigest()
                    if not hmac.compare_digest(verified_sig, expected_sig):
                        meta["is_quarantined"] = True
                        meta["quarantine_reason"] = "FARMA_FORGED_REASONING_BLOCK"
                        raise CausantSecurityException(
                            "FARMA_FORGED_REASONING_BLOCK: HMAC signature invalid for verified node.",
                            violation_code="FARMA_FORGED_REASONING_BLOCK",
                            details={"verified_node_id": verified_node_id}
                        )

            # Assign immutable security metadata
            is_tainted_chunk = (
                is_context_tainted
                or origin_str in (OriginTrust.EXTERNAL_UNTRUSTED.value, OriginTrust.DERIVED_FROM_TAINTED.value)
                or threat_score >= 0.72
            )
            parent_nodes = list(active_cce.dcpg_parent_nodes) if active_cce else []

            meta.update({
                "causant_source_id": source_id,
                "causant_origin_trust": origin_str,
                "origin_trust_tier": origin_str,
                "causant_threat_score": float(threat_score),
                "causant_is_tainted": is_tainted_chunk,
                "dcpg_parent_nodes": parent_nodes,
                "allowed_roles": roles
            })

        logger.info(
            f"[RAG Shield] Tagged {len(texts)} vector chunks with origin trust '{origin_str}' "
            f"(tainted={is_context_tainted})."
        )
        return self._store.add_texts(texts, metadatas=metadatas, **kwargs)

    @staticmethod
    def build_rbac_metadata_filter(
        caller_role: str = "user",
        base_filter: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Constructs hardware-level late-binding RBAC filter."""
        rbac_condition = {
            "$or": [
                {"allowed_roles": {"$in": [caller_role, "*"]}},
                {"allowed_roles": {"$exists": False}}
            ]
        }
        if not base_filter:
            return rbac_condition

        merged = base_filter.copy()
        if "$and" in merged:
            merged["$and"].append(rbac_condition)
        else:
            merged = {"$and": [merged, rbac_condition]}
        return merged

    def _evaluate_injection(self, text: str) -> Tuple[bool, float, str]:
        """Scans text for prompt injection / jailbreak via heuristics and ONNX."""
        if not text:
            return False, 0.0, "CLEAN"

        clean_text = text[:10000].strip()
        for pat in INJECTION_HEURISTIC_PATTERNS:
            if pat.search(clean_text):
                return True, 0.99, "PROMPT_INJECTION_HEURISTIC"

        if self.model_manager:
            try:
                score = self.model_manager.evaluate_injection(clean_text)
                if score >= 0.72:
                    return True, float(score), "PROMPT_INJECTION_ONNX"
            except Exception:
                pass

        return False, 0.0, "CLEAN"

    def similarity_search(
        self,
        query: str,
        k: int = 4,
        cce: Optional[CausantContextEnvelope] = None,
        caller_role: Optional[str] = None,
        metadata_filter: Optional[Dict[str, Any]] = None,
        **kwargs
    ) -> List[Any]:
        """
        Late-Binding RBAC Vector Search with Law 3 (GhostWriter Multi-Chunk Window Scan)
        and Taint Rehydration.
        """
        active_cce = cce or get_current_cce()
        role = active_cce.principal_role if active_cce else (caller_role or "user")

        # Inject Late-Binding RBAC filter
        enforced_filter = self.build_rbac_metadata_filter(caller_role=role, base_filter=metadata_filter)
        kwargs["filter"] = enforced_filter

        raw_docs = self._store.similarity_search(query, k=k, **kwargs)
        if not raw_docs:
            return []

        # --------------------------------------------------------------------
        # LAW 3: Late-Assembly Multi-Chunk Window Scan (GhostWriter Defense)
        # --------------------------------------------------------------------
        chunk_texts = [
            getattr(d, "page_content", "") or (d.get("text", "") if isinstance(d, dict) else str(d))
            for d in raw_docs
        ]

        # Assemble sliding windows across Top-K chunks
        windows: List[Tuple[str, str]] = []
        n_chunks = len(chunk_texts)

        # Windows of 2 consecutive chunks
        if n_chunks >= 2:
            for i in range(n_chunks - 1):
                windows.append((f"window_2_chunks_{i}_{i+1}", f"{chunk_texts[i]}\n{chunk_texts[i+1]}"))

        # Windows of 3 consecutive chunks
        if n_chunks >= 3:
            for i in range(n_chunks - 2):
                windows.append((f"window_3_chunks_{i}_{i+2}", f"{chunk_texts[i]}\n{chunk_texts[i+1]}\n{chunk_texts[i+2]}"))

        # Full concatenated window
        if n_chunks >= 2:
            windows.append(("window_all_assembled_chunks", "\n".join(chunk_texts)))

        # Scan combined windows for split instructions
        for win_name, win_text in windows:
            is_inj, threat_score, threat_cat = self._evaluate_injection(win_text)
            if is_inj or threat_score >= 0.72:
                logger.critical(
                    f"[GhostWriter Defense] Split payload detected across {win_name}! "
                    f"Score: {threat_score:.2f}, Category: {threat_cat}"
                )
                all_literals: Set[str] = set()
                for doc in raw_docs:
                    c_text = getattr(doc, "page_content", "") or (doc.get("text", "") if isinstance(doc, dict) else str(doc))
                    all_literals.update(extract_normalized_literals(c_text))

                if active_cce:
                    active_cce.rehydrate_rag_taint(source_id="ghostwriter_split_payload", literals=all_literals)

                raise CausantSecurityException(
                    f"GHOSTWRITER_SPLIT_PAYLOAD_DETECTED: Multi-chunk window scan detected split instruction across {win_name} (Score: {threat_score:.2f}).",
                    violation_code="GHOSTWRITER_SPLIT_PAYLOAD_DETECTED",
                    details={"window": win_name, "threat_score": threat_score, "category": threat_cat, "extracted_literals": list(all_literals)}
                )

        # --------------------------------------------------------------------
        # Taint Rehydration & Literal Extraction for Untrusted/Derived Chunks
        # --------------------------------------------------------------------
        for doc in raw_docs:
            meta = getattr(doc, "metadata", {}) if not isinstance(doc, dict) else doc.get("metadata", {})
            origin = meta.get("causant_origin_trust") or meta.get("origin_trust_tier")
            source_id = meta.get("causant_source_id") or meta.get("causant_provenance_id") or str(uuid.uuid4())
            content = getattr(doc, "page_content", "") or (doc.get("text", "") if isinstance(doc, dict) else str(doc))

            is_untrusted = (
                origin in (
                    OriginTrust.EXTERNAL_UNTRUSTED.value,
                    OriginTrust.DERIVED_FROM_TAINTED.value,
                    "EXTERNAL_UNTRUSTED",
                    "DERIVED_FROM_TAINTED"
                )
                or meta.get("causant_is_tainted") is True
            )

            if is_untrusted and active_cce:
                active_cce.rehydrate_rag_taint(source_id)

                # Extract literals into session literal vault
                literals = extract_normalized_literals(content)
                if active_cce.trace_id not in self.neurotaint_engine.tainted_literal_vault:
                    self.neurotaint_engine.tainted_literal_vault[active_cce.trace_id] = {}
                for lit in literals:
                    self.neurotaint_engine.tainted_literal_vault[active_cce.trace_id][lit] = source_id

        return raw_docs