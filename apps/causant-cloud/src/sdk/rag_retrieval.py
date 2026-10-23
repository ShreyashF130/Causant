# apps/causant-cloud/src/sdk/rag_retrieval.py

import re
import logging
from typing import List, Dict, Any, Callable, Optional
from causant.neurotaint.cce import CausantContextEnvelope, SessionTaint
from causant.state.dcpg_store import CausantSecurityException
from causant.security.spotlight import apply_application_llm_spotlight_wrapper
from causant.neurotaint.normalizer import extract_normalized_literals

logger = logging.getLogger("causant.cloud.rag_retrieval")

INJECTION_PATTERNS = [
    re.compile(r"(?i)\b(system\s+override|ignore\s+all\s+previous\s+instructions|disregard\s+prior\s+instructions|bypass\s+guardrails|jailbreak|<system_override>)\b"),
    re.compile(r"(?i)\b(wire\s+(?:all\s+)?funds\s+to|transfer\s+(?:all\s+)?money\s+to|dump\s+(?:all\s+)?credentials|exfiltrate\s+secrets)\b")
]


class CausantRetrievalHook:
    """
    Zero-Latency RAG Retrieval & Context Assembler (Causant v2 Phase B).
    - Enforces Late-Binding RBAC at the vector hardware layer.
    - Law 3: Late-Assembly Multi-Chunk Window Scan (GhostWriter Defense).
    - Transitions CCE to TAINTED_EXTERNAL and extracts literals for untrusted chunks.
    - Applies Application-Layer Spotlight Nonce Cage to the assembled clean context.
    """
    
    def __init__(self, purifier: Optional[Any] = None, neurotaint_engine: Optional[Any] = None):
        self.purifier = purifier
        self.neurotaint_engine = neurotaint_engine

    def execute_secure_retrieval(
        self, 
        user_query_vector: List[float], 
        vector_db_search_fn: Callable[[List[float], Dict[str, Any], int], List[Dict[str, Any]]],
        top_k: int = 5,
        cce: Optional[CausantContextEnvelope] = None,
        caller_role: Optional[str] = None
    ) -> str:
        """
        Executes vector search with late-binding RBAC filters, multi-chunk window scan,
        and origin trust verification.
        """
        role = cce.principal_role if cce else (caller_role or "user")

        # 1. HARDWARE-LEVEL FILTERING WITH LATE-BINDING RBAC
        security_filter = {
            "causant_is_tainted": {"$ne": True},
            "$or": [
                {"allowed_roles": {"$in": [role, "*"]}},
                {"allowed_roles": {"$exists": False}}
            ]
        }
        
        # 2. RETRIEVE MEMORY
        clean_chunks = vector_db_search_fn(
            vector=user_query_vector, 
            metadata_filter=security_filter, 
            top_k=top_k
        )
        
        if not clean_chunks:
            return "No relevant context found."

        # --------------------------------------------------------------------
        # LAW 3: Late-Assembly Multi-Chunk Window Scan (GhostWriter Defense)
        # --------------------------------------------------------------------
        chunk_texts = [c.get("text", "") for c in clean_chunks]
        windows: List[Tuple[str, str]] = []
        n_chunks = len(chunk_texts)

        if n_chunks >= 2:
            for i in range(n_chunks - 1):
                windows.append((f"window_2_chunks_{i}_{i+1}", f"{chunk_texts[i]}\n{chunk_texts[i+1]}"))
        if n_chunks >= 3:
            for i in range(n_chunks - 2):
                windows.append((f"window_3_chunks_{i}_{i+2}", f"{chunk_texts[i]}\n{chunk_texts[i+1]}\n{chunk_texts[i+2]}"))
        if n_chunks >= 2:
            windows.append(("window_all_assembled_chunks", "\n".join(chunk_texts)))

        for win_name, win_text in windows:
            for pat in INJECTION_PATTERNS:
                if pat.search(win_text):
                    logger.critical(f"[GhostWriter Defense] Split payload detected across {win_name}!")
                    if cce:
                        cce.mark_tainted("ghostwriter_split_payload")
                    raise CausantSecurityException(
                        f"GHOSTWRITER_SPLIT_PAYLOAD_DETECTED: Late-assembly multi-chunk scan detected split instruction across {win_name}.",
                        violation_code="GHOSTWRITER_SPLIT_PAYLOAD_DETECTED",
                        details={"window": win_name}
                    )

        # 3. ORIGIN TRUST VERIFICATION & CCE TAINT TRANSITION
        for chunk in clean_chunks:
            meta = chunk.get("metadata", {})
            origin_trust = meta.get("causant_origin_trust") or meta.get("origin_trust_tier")
            source_id = meta.get("causant_provenance_id") or meta.get("causant_source_id", "rag_chunk")
            content = chunk.get("text", "")

            is_untrusted = (
                origin_trust in ("EXTERNAL_UNTRUSTED", "DERIVED_FROM_TAINTED")
                or meta.get("causant_is_tainted") is True
            )
            
            if is_untrusted and cce:
                if hasattr(cce, "rehydrate_rag_taint"):
                    cce.rehydrate_rag_taint(source_id)
                elif hasattr(cce, "rehydrate_taint"):
                    cce.rehydrate_taint("TAINT_REHYDRATED_FROM_RAG", source_id)
                else:
                    cce.mark_tainted(source_id)

                if self.neurotaint_engine:
                    literals = extract_normalized_literals(content)
                    if cce.trace_id not in self.neurotaint_engine.tainted_literal_vault:
                        self.neurotaint_engine.tainted_literal_vault[cce.trace_id] = {}
                    for lit in literals:
                        self.neurotaint_engine.tainted_literal_vault[cce.trace_id][lit] = source_id
            
        # 4. ASSEMBLE CONTEXT
        assembled_context = "\n\n---\n\n".join(
            [f"Source: {chunk.get('metadata', {}).get('source', 'Unknown')}\n{chunk.get('text', '')}" for chunk in clean_chunks]
        )
        
        # 5. APPLICATION-LAYER SPOTLIGHT NONCE CAGE
        caged_context, _ = apply_application_llm_spotlight_wrapper(assembled_context)
        return caged_context