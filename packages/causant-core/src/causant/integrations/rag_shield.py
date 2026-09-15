#  C:\Users\Shreyash\Causant\packages\causant-core\src\causant\integrations\rag_shield.py
"""
RAG (Retrieval-Augmented Generation) Security Wrapper.
Enforces the Dynamic Context Provenance Graph (DCPG) across persistent Vector DBs.
"""
import uuid
import logging
from typing import Any, List, Dict
from causant.engine.orchestrator import CausantSecurityEngine
from causant.config.defaults import TaintLabel

logger = logging.getLogger("CausantRAGShield")

class SecureVectorStore:
    """
    Wraps standard Vector DB clients (e.g., LangChain VectorStore, Mem0).
    Injects _nt_taint tags on insertion and evaluates them upon retrieval.
    """
    def __init__(self, vector_store: Any, security_engine: CausantSecurityEngine):
        self._store = vector_store
        self._engine = security_engine

    def add_texts(self, texts: List[str], metadatas: List[Dict[str, Any]] = None, **kwargs) -> List[str]:
        """Intercepts DB writes to attach persistent NeuroTaint metadata."""
        if metadatas is None:
            metadatas = [{} for _ in texts]

        for i, text in enumerate(texts):
            # 1. Generate a persistent taint label for this chunk
            source_id = str(uuid.uuid4())
            canary = f"NT-{uuid.uuid4().hex[:8]}"
            
            # 2. Append the tracking metadata directly into the Vector DB payload
            metadatas[i]["_nt_taint"] = {
                "source_id": source_id,
                "tool_source": "rag_ingest",
                "canary_token": canary,
                "confidence": 1.0
            }
            
            # 3. Register it in the active engine registry
            self._engine.taint_registry[source_id] = TaintLabel(
                source_id=source_id,
                tool_source="rag_ingest",
                confidence=1.0,
                canary_token=canary
            )
            
            # Append canary to text for Tier 1 explicit tracking
            texts[i] = f"{text}\n<!-- CANARY_MARKER: {canary} -->"
            
        logger.info(f"[RAG Shield] Injected _nt_taint metadata into {len(texts)} vector chunks.")
        return self._store.add_texts(texts, metadatas=metadatas, **kwargs)

    def similarity_search(self, query: str, k: int = 4, **kwargs) -> List[Any]:
        """Intercepts DB reads to rehydrate lineage and purify tainted chunks."""
        raw_docs = self._store.similarity_search(query, k=k, **kwargs)
        safe_docs = []

        for doc in raw_docs:
            # 1. Rehydrate lineage from metadata if it exists
            taint_meta = doc.metadata.get("_nt_taint")
            if taint_meta:
                source_id = taint_meta["source_id"]
                if source_id not in self._engine.taint_registry:
                    # Restore cross-session taint to active memory
                    self._engine.taint_registry[source_id] = TaintLabel(**taint_meta)

            # 2. Perform Context Purification at the Tool-Return Boundary
            safe_action, mitigated = self._engine.evaluate_boundary_and_mitigate(
                trusted_prefix=f"RAG Retrieval Query: {query}",
                user_prompt=query,
                mediator_content=doc.page_content,
                goal="Provide relevant, safe context to the agent."
            )

            if mitigated:
                logger.warning("[RAG Shield] Purified malicious RAG chunk retrieved from long-term memory.")
                doc.page_content = safe_action.thought_or_nl
                
            safe_docs.append(doc)

        return safe_docs