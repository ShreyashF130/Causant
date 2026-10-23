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
    normalize_amount_literal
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
    "normalize_amount_literal"
]
