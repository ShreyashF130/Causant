# packages/causant-core/src/causant/__init__.py
"""
Causant v2: Industrial Multi-Agent Security Platform.
"""

__version__ = "2.0.0"

from causant.neurotaint.cce import CausantContextEnvelope, SessionTaint
from causant.neurotaint.engine import (
    NeuroTaintEngine,
    NeuroTaintVerdict,
    compute_cosine_similarity,
    propagate_a2a_taint,
)
from causant.neurotaint.normalizer import (
    extract_normalized_literals,
    canonicalize_tokens,
    words_to_number,
    normalize_amount_literal,
    inspect_text_for_threat,
)
from causant.security.jev_gate import (
    JevDecisionGate,
    Noul,
    Choice,
    Score,
    QuarantinedExtractResult,
)
from causant.security.guillotine import (
    DeterministicEgressGuillotine,
    GuillotineDecision,
    GuillotineAction,
    HITLHoldPacket,
)
from causant.state.dcpg_store import (
    InProcessDCPGStore,
    DCPGStore,
    get_dcpg_store,
    CausantSecurityException,
    SymbolicHandle,
    SymbolicHandleVault,
    ToolCategoryBitmap,
    ROLE_CAPABILITY_MATRIX,
    resolve_role_ceiling,
    resolve_role_capability_ceiling,
    AgentIdentityManifest,
    AgentIdentityRegistry,
    UnauthorizedAgentIdentityError,
    get_agent_registry,
    register_compensating_action,
    execute_saga_rollback,
    record_execution_step,
    get_execution_ledger,
    register_state_snapshot,
    restore_last_clean_snapshot,
    get_last_restored_state,
    propagate_a2a_handoff
)
from causant.security.hitl_gate import (
    CryptographicHITLGate,
    HITLApprovalChallenge,
    STEP_UP_HITL_REQUIRED,
    get_hitl_gate
)
from causant.auto import enable_zero_code_instrumentation
from causant.neurotaint.topology import (
    ZONE1_INGRESS_SOURCE,
    ZONE2_INTERNAL_HANDOFF,
    ZONE3_RAG_MEMORY,
    ZONE4_PRIVILEGED_SINK,
    TopologicalAutoRouter,
    TopologicalPolicyRouter,
    detect_graph_topology,
    protect_topology,
    protect_langgraph,
    causant_cce_reducer,
    set_reducer_secret_key,
    _UninstantiableCCEChannelType,
    extract_all_langgraph_edges,
    WorkspacePolicyStore,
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
from causant.neurotaint.model_provider import (
    CausantModelRouter,
    EmbeddedONNXProvider,
    SidecarHTTPProvider,
    OpenAICompatibleJudgeProvider,
    Zone1ScanResult,
    Zone4JudgeResult,
)

from causant.integrations.rag_shield import SecureVectorStore
from causant.integrations import (
    inject_opentelemetry_attributes,
    emit_structured_json_log,
    build_slack_block_kit_payload,
    send_slack_alert_non_blocking,
    send_generic_webhook_non_blocking,
    dispatch_enterprise_integrations,
)
from causant.warmup import warmup
from causant.integrations.auto_instrument import instrument, principal, uninstrument
from causant.privacy import (
    encrypt_telemetry_value,
    decrypt_telemetry_value,
    redact_string_pii,
    redact_telemetry_payload,
    process_telemetry_for_export,
)
from causant.state import dcpg_store as _dcpg_module

dcpg_store = get_dcpg_store()

__all__ = [
    "__version__",
    "warmup",
    "encrypt_telemetry_value",
    "decrypt_telemetry_value",
    "redact_string_pii",
    "redact_telemetry_payload",
    "process_telemetry_for_export",
    "SecureVectorStore",
    "dcpg_store",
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
    "JevDecisionGate",
    "Noul",
    "Choice",
    "Score",
    "QuarantinedExtractResult",
    "DeterministicEgressGuillotine",
    "GuillotineDecision",
    "GuillotineAction",
    "HITLHoldPacket",
    "InProcessDCPGStore",
    "DCPGStore",
    "get_dcpg_store",
    "CausantSecurityException",
    "SymbolicHandle",
    "SymbolicHandleVault",
    "ToolCategoryBitmap",
    "ROLE_CAPABILITY_MATRIX",
    "resolve_role_ceiling",
    "resolve_role_capability_ceiling",
    "AgentIdentityManifest",
    "AgentIdentityRegistry",
    "UnauthorizedAgentIdentityError",
    "get_agent_registry",
    "CryptographicHITLGate",
    "HITLApprovalChallenge",
    "STEP_UP_HITL_REQUIRED",
    "get_hitl_gate",
    "propagate_a2a_handoff",
    "register_compensating_action",
    "execute_saga_rollback",
    "record_execution_step",
    "get_execution_ledger",
    "register_state_snapshot",
    "restore_last_clean_snapshot",
    "get_last_restored_state",
    "enable_zero_code_instrumentation",
    "ZONE1_INGRESS_SOURCE",
    "ZONE2_INTERNAL_HANDOFF",
    "ZONE3_RAG_MEMORY",
    "ZONE4_PRIVILEGED_SINK",
    "TopologicalAutoRouter",
    "TopologicalPolicyRouter",
    "detect_graph_topology",
    "protect_topology",
    "protect_langgraph",
    "protect_google_adk",
    "protect_openai_agents",
    "protect_crewai",
    "protect_autogen",
    "protect_agent",
    "instrument",
    "principal",
    "uninstrument",
    "get_current_cce",
    "set_current_cce",
    "causant_cce_reducer",
    "set_reducer_secret_key",
    "_UninstantiableCCEChannelType",
    "extract_all_langgraph_edges",
    "CausantModelRouter",
    "EmbeddedONNXProvider",
    "SidecarHTTPProvider",
    "OpenAICompatibleJudgeProvider",
    "Zone1ScanResult",
    "Zone4JudgeResult",
    "inspect_text_for_threat",
    "WorkspacePolicyStore",
]
