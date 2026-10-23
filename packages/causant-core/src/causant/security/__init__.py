# packages/causant-core/src/causant/security/__init__.py
"""
Causant v2 Security Subsystem:
- JevDecisionGate & Typesafe jev-1.13.0 Primitives (Noul, Choice, Score)
- Deterministic Egress Guillotine
"""

from causant.security.jev_gate import (
    JevDecisionGate,
    Noul,
    Choice,
    Score,
    QuarantinedExtractResult,
    OpenDecisionsLocalEngine,
    OpenDecisionsEngine
)
from causant.security.guillotine import (
    DeterministicEgressGuillotine,
    GuillotineDecision,
    GuillotineAction,
    HITLHoldPacket
)
from causant.security.receipt import (
    generate_causant_receipt,
    inject_otel_attributes
)

__all__ = [
    "JevDecisionGate",
    "OpenDecisionsLocalEngine",
    "OpenDecisionsEngine",
    "Noul",
    "Choice",
    "Score",
    "QuarantinedExtractResult",
    "DeterministicEgressGuillotine",
    "GuillotineDecision",
    "GuillotineAction",
    "HITLHoldPacket",
    "generate_causant_receipt",
    "inject_otel_attributes"
]
