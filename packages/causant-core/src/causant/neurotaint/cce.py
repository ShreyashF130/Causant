# packages/causant-core/src/causant/neurotaint/cce.py
"""
Re-export module for Causant Context Envelope (CCE).
Canonical definition lives in `causant.state.dcpg_store`.
"""

from causant.state.dcpg_store import (
    CausantSecurityException,
    SymbolicHandle,
    SymbolicHandleVault,
    CausantContextEnvelope,
    SessionTaint,
    ToolCategoryBitmap,
    TaintBool,
    propagate_a2a_handoff,
    DCPGNodeRecord,
    DCPGEdgeRecord,
    InProcessDCPGStore,
    DCPGStore,
    get_dcpg_store
)

__all__ = [
    "CausantSecurityException",
    "SymbolicHandle",
    "SymbolicHandleVault",
    "CausantContextEnvelope",
    "SessionTaint",
    "ToolCategoryBitmap",
    "TaintBool",
    "propagate_a2a_handoff",
    "DCPGNodeRecord",
    "DCPGEdgeRecord",
    "InProcessDCPGStore",
    "DCPGStore",
    "get_dcpg_store"
]
