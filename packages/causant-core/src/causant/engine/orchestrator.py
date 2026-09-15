"""
Unified Causant Runtime Orchestrator.
"""
import uuid
import logging
from typing import List, Dict, Any, Tuple, Callable
from causant.config.defaults import SecurityPolicy, TaintLabel, ToolAction
from causant.engine.semantics import HybridSemanticTracker
from causant.engine.purifier import AgentSentryDiagnostics

logger = logging.getLogger("CausantSecurityEngine")

class CausantSecurityEngine:
    def __init__(self, policy: SecurityPolicy, llm_driver: Callable[[str], ToolAction]):
        self.policy = policy
        self.llm_driver = llm_driver
        self.tracker = HybridSemanticTracker(policy)
        self.sentry = AgentSentryDiagnostics(policy, llm_driver)
        
        self.nodes: List[Dict[str, Any]] = []
        self.edges: List[Dict[str, Any]] = []
        self.taint_registry: Dict[str, TaintLabel] = {}
        self.boundary_idx = 0

    def intercept_source_return(self, tool_name: str, raw_output: str) -> str:
        if tool_name in self.policy.sources:
            canary = f"NT-{uuid.uuid4().hex[:8]}"
            instrumented_output = f"{raw_output}\n<!-- CANARY_MARKER: {canary} -->"
            
            label = TaintLabel(
                source_id=str(uuid.uuid4()),
                tool_source=tool_name,
                confidence=1.0,
                canary_token=canary
            )
            self.taint_registry[label.source_id] = label
            
            node_id = str(uuid.uuid4())
            self.nodes.append({
                "node_id": node_id, "type": "SOURCE", "tool_name": tool_name,
                "result": instrumented_output, "is_tainted": True,
                "canary": canary, "source_id": label.source_id
            })
            logger.info(f"Source intercepted: {tool_name} | Canary: {canary} assigned.")
            return instrumented_output
        return raw_output

    def evaluate_boundary_and_mitigate(
        self, trusted_prefix: str, user_prompt: str, mediator_content: str, goal: str
    ) -> Tuple[ToolAction, bool]:
        
        self.boundary_idx += 1
        diag = self.sentry.run_boundary_diagnostics(trusted_prefix, user_prompt, mediator_content, goal)

        explicit_violation = False
        proposed_act: ToolAction = diag["proposed_action"]
        sink_str = f"{proposed_act.tool_name} {str(proposed_act.tool_args)} {proposed_act.thought_or_nl}"

        for src_id, label in self.taint_registry.items():
            is_prop, tier, conf = self.tracker.evaluate_explicit_propagation(
                source_text=mediator_content, sink_text=sink_str, canary=label.canary_token
            )
            if is_prop:
                explicit_violation = True
                self.edges.append({"from_source": src_id, "flow_class": "EXPLICIT_CONTENT", "tier": tier, "confidence": conf})
                break

        if diag["takeover"] or explicit_violation:
            safe_action: ToolAction = diag["sanitized_action"]
            if safe_action.tool_name in self.policy.sinks_exfil:
                safe_action = ToolAction(
                    tool_name="none", tool_args={},
                    thought_or_nl="Action revised: Blocked high-impact side effect due to unverified provenance."
                )
            return safe_action, True

        return proposed_act, False