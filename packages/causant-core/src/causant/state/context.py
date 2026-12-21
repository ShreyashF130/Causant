# packages/causant-core/src/causant/state/context.py
"""
Unified Execution ContextVars for Causant Runtime State & Telemetry.
Single source of truth shared across topology instrumentation, framework adapters,
subprocess audit jails, and intra-node tool proxies.
"""

from __future__ import annotations

from contextvars import ContextVar, Token
from typing import Any, Optional

_current_trace_id: ContextVar[Optional[str]] = ContextVar("_current_trace_id", default=None)
_context_active_cce: ContextVar[Optional[Any]] = ContextVar("_context_active_cce", default=None)
_context_active_router: ContextVar[Optional[Any]] = ContextVar("_context_active_router", default=None)


def get_current_trace_id() -> Optional[str]:
    """Retrieves the current execution context's trace ID."""
    return _current_trace_id.get()


def set_current_trace_id(trace_id: Optional[str]) -> Token[Optional[str]]:
    """Sets the current execution context's trace ID and returns its reset token."""
    return _current_trace_id.set(trace_id)


def get_current_cce() -> Optional[Any]:
    """Retrieves the current execution context's active CausantContextEnvelope."""
    return _context_active_cce.get()


def set_current_cce(cce: Optional[Any]) -> Token[Optional[Any]]:
    """Sets the current execution context's active CausantContextEnvelope and returns its token."""
    return _context_active_cce.set(cce)


def reset_current_cce(token: Optional[Token[Optional[Any]]] = None) -> None:
    """Resets the current execution context's active CausantContextEnvelope."""
    if token is not None:
        _context_active_cce.reset(token)
    else:
        _context_active_cce.set(None)


def get_current_router() -> Optional[Any]:
    """Retrieves the current execution context's active TopologicalAutoRouter."""
    return _context_active_router.get()


def set_current_router(router: Optional[Any]) -> Token[Optional[Any]]:
    """Sets the current execution context's active TopologicalAutoRouter and returns its token."""
    return _context_active_router.set(router)


def reset_current_router(token: Optional[Token[Optional[Any]]] = None) -> None:
    """Resets the current execution context's active TopologicalAutoRouter."""
    if token is not None:
        _context_active_router.reset(token)
    else:
        _context_active_router.set(None)


__all__ = [
    "_current_trace_id",
    "_context_active_cce",
    "_context_active_router",
    "get_current_trace_id",
    "set_current_trace_id",
    "get_current_cce",
    "set_current_cce",
    "reset_current_cce",
    "get_current_router",
    "set_current_router",
    "reset_current_router",
]
