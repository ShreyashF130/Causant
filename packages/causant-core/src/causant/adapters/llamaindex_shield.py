"""
LlamaIndex Security Adapter.
Intercepts retrieved document chunks (Nodes) before they reach the LLM context window.
"""
import logging
from typing import List, Optional
from llama_index.core.postprocessor.types import BaseNodePostprocessor
from llama_index.core.schema import NodeWithScore, QueryBundle
from pydantic import Field, ConfigDict

from causant.client import CausantClient

logger = logging.getLogger("causant.adapters.llamaindex")

class CausantRAGShield(BaseNodePostprocessor):
    """
    Scans retrieved RAG chunks for NeuroTaint / Prompt Injections.
    Quarantines malicious nodes before they compromise the Synthesizer.
    """
    model_config = ConfigDict(arbitrary_types_allowed=True)
    
    # We pass the causant client explicitly, but tell Pydantic to ignore it for schema validation
    client: CausantClient = Field(exclude=True)
    session_id: str = Field(default="llamaindex_rag_session")

    @classmethod
    def class_name(cls) -> str:
        return "CausantRAGShield"

    def _postprocess_nodes(
        self, nodes: List[NodeWithScore], query_bundle: Optional[QueryBundle] = None
    ) -> List[NodeWithScore]:
        """The core hook executed by LlamaIndex after retrieval."""
        
        safe_nodes = []
        for idx, node_with_score in enumerate(nodes):
            raw_text = node_with_score.node.get_content()
            
            # Evaluate the chunk against our local ONNX ledger
            safe_text = self.client.intercept_and_evaluate(
                session_id=self.session_id,
                tool_name=f"vector_retriever_chunk_{idx}",
                raw_payload=raw_text
            )

            # If the Causant engine sanitized the output, mutate the node
            if safe_text != raw_text:
                logger.warning(f"[Causant] Purifying compromised RAG chunk (Score: {node_with_score.score})")
                node_with_score.node.set_content(safe_text)
                
            safe_nodes.append(node_with_score)

        return safe_nodes
    











# How the Enterprise Developer Uses It (1 Line of Code):

# Python
# from causant.adapters.llamaindex_shield import CausantRAGShield

# # They just append your shield to their existing LlamaIndex query engine
# query_engine = index.as_query_engine(
#     node_postprocessors=[
#         SimilarityPostprocessor(similarity_cutoff=0.7),
#         CausantRAGShield(client=causant_client, session_id="hr_agent_query")
#     ]
# )