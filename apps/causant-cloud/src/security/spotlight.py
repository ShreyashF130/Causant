# apps/causant-cloud/src/security/spotlight.py
"""
Re-export of Spotlight utilities for Causant Cloud.
"""
from causant.security.spotlight import (
    apply_application_llm_spotlight_wrapper,
    generate_spotlight_nonce
)

__all__ = [
    "apply_application_llm_spotlight_wrapper",
    "generate_spotlight_nonce"
]
