"""
Universal Tool Shield Adapter.
Intercepts standalone functions, custom while-loops, PydanticAI tools, or bespoke enterprise agents.
"""
import functools
import inspect
import logging
from typing import Callable, Any, Optional
from causant.client import CausantClient

logger = logging.getLogger("causant.adapters.universal")

def causant_shield(
    client: CausantClient, 
    tool_name: Optional[str] = None,
    session_id_kwarg: str = "session_id"
):
    """
    Universal Decorator supporting both sync and async execution paths.
    
    Usage:
        @causant_shield(client=causant, tool_name="fetch_user_email")
        async def fetch_user_email(user_id: str, session_id: str = "default_sess"):
            ...
    """
    def decorator(func: Callable) -> Callable:
        target_name = tool_name or func.__name__

        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs) -> Any:
            try:
                raw_result = await func(*args, **kwargs)
            except Exception as e:
                logger.error(f"[Causant] Execution failed in wrapped tool {target_name}: {e}")
                raise e

            session_id = str(kwargs.get(session_id_kwarg, "universal_session"))
            return _evaluate_and_route(client, session_id, target_name, raw_result)

        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs) -> Any:
            try:
                raw_result = func(*args, **kwargs)
            except Exception as e:
                logger.error(f"[Causant] Execution failed in wrapped tool {target_name}: {e}")
                raise e

            session_id = str(kwargs.get(session_id_kwarg, "universal_session"))
            return _evaluate_and_route(client, session_id, target_name, raw_result)

        if inspect.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper

    return decorator

def _evaluate_and_route(client: CausantClient, session_id: str, tool_name: str, raw_result: Any) -> Any:
    """Evaluates payload and enforces OBSERVE / SANITIZE / BLOCK policies."""
    payload_str = str(raw_result)
    
    # intercept_and_evaluate handles OBSERVE, SANITIZE, or raises CausantSecurityException on BLOCK
    safe_output = client.intercept_and_evaluate(
        session_id=session_id,
        tool_name=tool_name,
        raw_payload=payload_str
    )

    # If sanitized (safe_output != payload_str), return the sanitized string.
    # Otherwise, preserve the exact native Python object returned by the underlying function.
    if safe_output != payload_str:
        return safe_output
    return raw_result


# models:
#   injection_classifier:
#     provider: "local_onnx"
#     path: "./models/deberta-injection-onnx"

# policies:
#   # The user explicitly defines what happens when an attack is detected
#   default_enforcement_mode: "SANITIZE" # Options: OBSERVE, SANITIZE, BLOCK