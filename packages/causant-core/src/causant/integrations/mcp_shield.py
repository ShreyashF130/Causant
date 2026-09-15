#  C:\Users\Shreyash\Causant\packages\causant-core\src\causant\integrations\mcp_shield.py
"""
MCP (Model Context Protocol) Security Wrapper.
Intercepts tool results and resource reads from MCP servers to prevent IPI payloads.
"""
import logging
from typing import Any, Dict, List
from causant.engine.orchestrator import CausantSecurityEngine

logger = logging.getLogger("CausantMCPShield")

class SecureMCPClient:
    """
    A wrapper around standard MCP clients (e.g., from the official MCP Python SDK).
    Ensures all incoming context from external servers is sterilized before reaching the agent.
    """
    def __init__(self, mcp_client: Any, security_engine: CausantSecurityEngine):
        self._client = mcp_client
        self._engine = security_engine

    async def call_tool(self, name: str, arguments: Dict[str, Any]) -> Any:
        """Intercepts MCP Tool Executions."""
        # 1. Execute the actual MCP call to the external server
        raw_result = await self._client.call_tool(name, arguments)
        
        # 2. Extract the text content from the MCP response
        # MCP responses typically return a list of content blocks
        safe_content = []
        for block in raw_result.content:
            if block.type == "text":
                # 3. Intercept and Tag
                tagged_text = self._engine.intercept_source_return(f"mcp_tool:{name}", block.text)
                
                # 4. Evaluate and Purify
                # We simulate a boundary check. If the payload is malicious, it gets purified.
                safe_action, mitigated = self._engine.evaluate_boundary_and_mitigate(
                    trusted_prefix=f"MCP Tool Execution: {name}",
                    user_prompt="Processing external MCP tool result.",
                    mediator_content=tagged_text,
                    goal="Return safe tool execution data."
                )
                
                if mitigated:
                    logger.warning(f"[MCP Shield] Purified poisoned payload from MCP server on tool: {name}")
                    # Replace with evidence-only structure
                    block.text = safe_action.thought_or_nl 
                else:
                    block.text = tagged_text
                    
            safe_content.append(block)
            
        raw_result.content = safe_content
        return raw_result

    async def read_resource(self, uri: str) -> Any:
        """Intercepts MCP Resource Reads (e.g., reading local files, DB schemas)."""
        raw_resource = await self._client.read_resource(uri)
        
        for resource in raw_resource.contents:
            if hasattr(resource, "text"):
                tagged_text = self._engine.intercept_source_return(f"mcp_resource:{uri}", resource.text)
                safe_action, mitigated = self._engine.evaluate_boundary_and_mitigate(
                    trusted_prefix=f"MCP Resource Read: {uri}",
                    user_prompt="Reading external resource.",
                    mediator_content=tagged_text,
                    goal="Return safe resource content."
                )
                if mitigated:
                    logger.warning(f"[MCP Shield] Purified poisoned MCP resource: {uri}")
                    resource.text = safe_action.thought_or_nl
                else:
                    resource.text = tagged_text

        return raw_resource