from pydantic import BaseModel, Field,ConfigDict
from typing import List, Optional
from datetime import datetime
from uuid import UUID

# NeuroTaint: Dynamic Context Provenance Graph (DCPG) Nodes
class DCPGNode(BaseModel):
    id: UUID
    session_id: UUID
    artifact_hash: str = Field(..., description="SHA-256 hash of the artifact content")
    source_type: str = Field(..., description="e.g., mcp_tool, vector_db, user_prompt")
    is_tainted: bool
    metadata_tags: dict = Field(default_factory=dict, description="Contains _nt_taint lineage data")

# NeuroTaint: Provenance Edges (Data Flow & Semantic Paraphrasing)
class DCPGEdge(BaseModel):
    id: UUID
    source_node_id: UUID
    target_node_id: UUID
    agent_name: str
    transformation_type: str = Field(..., description="exact_copy, summarized, semantic_paraphrase")

# AgentSentry: The Interception & Purification Ledger
class InterceptionEvent(BaseModel):
    id: UUID
    node_id: UUID
    intercepted_action: str = Field(..., description="The tool the agent attempted to call")
    purification_applied: bool = Field(..., description="True if AgentSentry sanitized the context")
    timestamp: datetime = Field(default_factory=datetime.utcnow)

# The Unified Payload sent by the local SDK
class TelemetryPayload(BaseModel):
    nodes: List[DCPGNode]
    edges: List[DCPGEdge]
    interceptions: List[InterceptionEvent]




class TelemetryIngestSchema(BaseModel):
    node_id: str
    session_hash: str = Field(..., description="Must be a hashed ID. Never raw PHI.")
    tool_name: str
    payload_hash: str
    payload_length: int
    threat_score: float
    is_tainted: bool
    category: str
    enforcement_mode: str
    latency_ms: float

    # THE HIPAA FIX: If a developer accidentally sends {"raw_text": "patient data"}, 
    # FastAPI instantly rejects the request and throws a 422 before processing.
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "node_id": "node_abc123",
                "session_hash": "a1b2c3d4e5f6...",
                "tool_name": "fetch_medical_record",
                "payload_hash": "f9g8h7...",
                "payload_length": 450,
                "threat_score": 0.99,
                "is_tainted": True,
                "category": "PROMPT_INJECTION",
                "enforcement_mode": "block",
                "latency_ms": 14.2
            }
        }
    )