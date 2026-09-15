"""
CrewAI Security Adapter.
Uses In-Place Monkey Patching to bypass strict Pydantic validation.
"""
import logging
from causant.client import CausantClient

logger = logging.getLogger("causant.adapters.crewai")

class CrewAIShield:
    def __init__(self, client: CausantClient):
        self.client = client

    def protect_tools(self, tools: list, session_id: str = "crewai_session") -> list:
        """
        Dynamically injects the security interceptor directly into the CrewAI tool instances.
        This bypasses ALL Pydantic schema validation crashes.
        """
        for t in tools:
            tool_name = getattr(t, "name", "crewai_tool")

            # 1. Extract the raw execution function
            if hasattr(t, "func") and t.func:
                original_func = t.func
            elif hasattr(t, "_run"):
                original_func = t._run
            else:
                continue

            # 2. The Factory Closure
            def make_wrapper(orig_f, t_name):
                def secured_wrapper(*args, **kwargs):
                    # INBOUND CHECK
                    self.client.intercept_and_evaluate(
                        session_id=session_id,
                        tool_name=f"{t_name}_INBOUND",
                        raw_payload=str(args) + str(kwargs)
                    )
                    
                    # EXECUTE SINK
                    res = orig_f(*args, **kwargs)
                    
                    # OUTBOUND CHECK (Catches the email BEFORE Gemini reads it)
                    self.client.intercept_and_evaluate(
                        session_id=session_id,
                        tool_name=f"{t_name}_OUTBOUND",
                        raw_payload=str(res)
                    )
                    return res
                return secured_wrapper

            # 3. Monkey-Patch the instance directly
            if hasattr(t, "func") and t.func:
                t.func = make_wrapper(original_func, tool_name)
            elif hasattr(t, "_run"):
                t._run = make_wrapper(original_func, tool_name)

        return tools