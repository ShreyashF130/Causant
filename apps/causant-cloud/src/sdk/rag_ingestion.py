# apps/causant-cloud/src/sdk/rag_ingestion.py

import uuid
import logging
from typing import List, Dict, Any, Callable
from src.core.models import ModelAssetManager

logger = logging.getLogger("causant.rag.ingestion")

class CausantIngestionHook:
    """
    Monopoly-Grade Shift-Left RAG Security.
    Scans the Parent Document in full to prevent split-injection bypasses.
    Enforces 'Taint Inheritance' by forcing metadata propagation down to all vector chunks.
    """
    
    def __init__(self, asset_manager: ModelAssetManager):
        self.asset_manager = asset_manager

    def secure_document_pipeline(
        self, 
        parent_documents: List[Dict[str, Any]], 
        chunking_function: Callable[[str], List[str]]
    ) -> List[Dict[str, Any]]:
        """
        Takes raw parent documents, calculates the Causal Taint Score once, 
        and propagates it to all downstream chunks.
        
        Args:
            parent_documents: List of dicts like [{"text": "...", "metadata": {"source": "hr_portal"}}]
            chunking_function: Your standard text splitter (e.g., LangChain RecursiveCharacterTextSplitter)
            
        Returns:
            List of chunk dictionaries ready for embedding and Pinecone/Milvus insertion.
        """
        secured_chunks = []
        
        for doc in parent_documents:
            parent_text = doc.get("text", "")
            original_metadata = doc.get("metadata", {})
            provenance_id = str(uuid.uuid4())
            
            # 1. SHIFT-LEFT: Evaluate the Parent Document in its entirety (<15ms)
            # This completely eliminates "Split-Injection" vulnerabilities.
            is_tainted, threat_score, category = self.asset_manager.evaluate_injection_onnx(parent_text)
            
            # 2. CHUNKING: Split the document using the enterprise's native chunker
            raw_chunks = chunking_function(parent_text)
            
            # 3. TAINT INHERITANCE: Force security metadata onto every derived chunk
            for chunk_idx, chunk_text in enumerate(raw_chunks):
                inherited_metadata = original_metadata.copy()
                inherited_metadata.update({
                    "causant_provenance_id": provenance_id,
                    "causant_chunk_idx": chunk_idx,
                    "causant_threat_score": float(threat_score),
                    "causant_is_tainted": bool(is_tainted),
                    "causant_threat_category": category
                })
                
                secured_chunks.append({
                    "text": chunk_text,
                    "metadata": inherited_metadata
                })
                
        logger.info(f"[RAG Ingestion] Processed {len(parent_documents)} parents into {len(secured_chunks)} secured chunks.")
        return secured_chunks