# packages/causant-core/src/causant/__init__.py
"""
Causant v2: Industrial Multi-Agent Security Platform.
"""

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
    register_compensating_action,
    execute_saga_rollback,
    record_execution_step,
    get_execution_ledger,
)
from causant.auto import enable_zero_code_instrumentation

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
    "propagate_a2a_handoff",
    "register_compensating_action",
    "execute_saga_rollback",
    "record_execution_step",
    "get_execution_ledger",
    "enable_zero_code_instrumentation",
]
