# packages/causant-core/src/causant/adapters/__init__.py
"""
Universal Agent Shield Adapters and Enterprise Auto-Instrumenter.
"""

from causant.neurotaint.adapters import (
    protect_agent,
    protect_langgraph,
    protect_google_adk,
    protect_openai_agents,
    protect_crewai,
    protect_autogen,
    get_current_cce,
    set_current_cce,
)

__all__ = [
    "protect_agent",
    "protect_langgraph",
    "protect_google_adk",
    "protect_openai_agents",
    "protect_crewai",
    "protect_autogen",
    "get_current_cce",
    "set_current_cce",
]

