# packages/causant-core/src/causant/neurotaint/__init__.py
"""
NeuroTaint v2: Industrial 5-Tier Data Provenance & Dynamic Context Provenance Graph (DCPG) Engine.
"""

from causant.neurotaint.cce import (
    CausantContextEnvelope,
    SessionTaint
)
from causant.neurotaint.engine import (
    NeuroTaintEngine,
    NeuroTaintVerdict,
    compute_cosine_similarity,
    propagate_a2a_taint
)
from causant.neurotaint.normalizer import (
    extract_normalized_literals,
    canonicalize_tokens,
    words_to_number,
    normalize_amount_literal,
)
from causant.neurotaint.model_provider import (
    CausantModelRouter,
    EmbeddedONNXProvider,
    SidecarHTTPProvider,
    OpenAICompatibleJudgeProvider,
    Zone1ScanResult,
    Zone4JudgeResult,
)
from causant.neurotaint.topology import (
    ZONE1_INGRESS_SOURCE,
    ZONE2_INTERNAL_HANDOFF,
    ZONE3_RAG_MEMORY,
    ZONE4_PRIVILEGED_SINK,
    TopologicalAutoRouter,
    TopologicalPolicyRouter,
    protect_topology,
    protect_langgraph
)
from causant.neurotaint.adapters import (
    protect_google_adk,
    protect_openai_agents,
    protect_crewai,
    protect_autogen,
    protect_agent,
    get_current_cce,
    set_current_cce,
)

__all__ = [
    "CausantContextEnvelope",
    "SessionTaint",
    "NeuroTaintEngine",
    "NeuroTaintVerdict",
    "compute_cosine_similarity",
    "propagate_a2a_taint",
    "extract_normalized_literals",
    "canonicalize_tokens",
    "words_to_number",
    "normalize_amount_literal",
    "ZONE1_INGRESS_SOURCE",
    "ZONE2_INTERNAL_HANDOFF",
    "ZONE3_RAG_MEMORY",
    "ZONE4_PRIVILEGED_SINK",
    "TopologicalAutoRouter",
    "TopologicalPolicyRouter",
    "protect_topology",
    "protect_langgraph",
    "protect_google_adk",
    "protect_openai_agents",
    "protect_crewai",
    "protect_autogen",
    "protect_agent",
    "get_current_cce",
    "set_current_cce",
    "CausantModelRouter",
    "EmbeddedONNXProvider",
    "SidecarHTTPProvider",
    "OpenAICompatibleJudgeProvider",
    "Zone1ScanResult",
    "Zone4JudgeResult",
]
