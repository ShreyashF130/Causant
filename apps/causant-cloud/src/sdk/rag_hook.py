# apps/causant-cloud/src/sdk/rag_hook.py

from typing import Dict, Any
from src.core.models import evaluate_injection_onnx

def embed_with_provenance(chunk_text: str, vector_db_client: Any) -> Dict[str, Any]:
    """
    Attaches a cryptographic taint score to the vector metadata BEFORE it is saved.
    This allows RAG pipelines to filter out poisoned memory natively.
    """
    # 1. Calculate the threat score instantly via ONNX
    is_tainted, threat_score, category = evaluate_injection_onnx(chunk_text)
    
    # 2. Generate the vector using standard OpenAI/MiniLM
    embedding_vector = vector_db_client.generate_embedding(chunk_text)
    
    # 3. Inject the security metadata directly into the vector payload
    metadata = {
        "text": chunk_text,
        "causant_threat_score": threat_score,
        "causant_is_tainted": is_tainted
    }
    
    return {
        "vector": embedding_vector,
        "metadata": metadata
    }