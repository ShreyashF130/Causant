# apps/causant-cloud/src/security/declassification.py
"""
Re-export of DeclassificationGate for Causant Cloud.
"""
from causant.security.declassification import (
    DeclassificationGate,
    DeclassificationAction,
    DeclassificationDecision,
    DEFAULT_SENSITIVE_TABLES,
    ALLOWED_AGGREGATIONS
)

__all__ = [
    "DeclassificationGate",
    "DeclassificationAction",
    "DeclassificationDecision",
    "DEFAULT_SENSITIVE_TABLES",
    "ALLOWED_AGGREGATIONS"
]
