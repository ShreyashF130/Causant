"""
AutoGen Security Adapter.
Registers reply interceptors to sanitize cross-agent dialogue and tool invocations.
"""
import logging
from typing import Dict, Optional, Union, Any, List
from causant.client import CausantClient

logger = logging.getLogger("causant.adapters.autogen")

class AutoGenShield:
    """
    Adapter for Microsoft AutoGen / AG2 multi-agent swarms.
    """
    def __init__(self, client: CausantClient):
        self.client = client

    def protect_agent(self, agent: Any, session_id: Optional[str] = None) -> None:
        """
        Attaches the security middleware directly to the target AutoGen agent.
        """
        try:
            import autogen  # type: ignore
        except ImportError:
            try:
                import autogen_agentchat as autogen  # type: ignore
            except ImportError:
                raise ImportError("AutoGen is not installed. Install `pyautogen` or `autogen-agentchat`.")

        active_session = session_id or f"autogen_{getattr(agent, 'name', 'agent')}"

        def _middleware(
            recipient: Any,
            messages: Optional[List[Dict[str, Any]]] = None,
            sender: Optional[Any] = None,
            config: Optional[Any] = None
        ) -> tuple[bool, Union[str, Dict[str, Any], None]]:
            if not messages:
                return False, None

            latest = messages[-1]
            raw_content = str(latest.get("content", ""))
            sender_name = getattr(sender, "name", "unknown_sender")

            safe_content = self.client.intercept_and_evaluate(
                session_id=active_session,
                tool_name=f"agent_message:{sender_name}",
                raw_payload=raw_content
            )

            # If sanitized or blocked, halt normal processing and inject safe response
            if safe_content != raw_content:
                return True, safe_content

            return False, None

        # Register at position 1 (highest priority before standard reply triggers)
        agent.register_reply(
            [autogen.Agent, None],
            _middleware,
            position=1
        )
        logger.info(f"[Causant] Shield registered for AutoGen agent: {getattr(agent, 'name', 'unnamed')}")