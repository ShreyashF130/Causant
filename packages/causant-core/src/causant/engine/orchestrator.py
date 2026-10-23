"""
Unified Causant Runtime Orchestrator with Multi-Agent Saga Rollback.
"""
import uuid
import logging
from typing import List, Dict, Any, Tuple, Callable, Optional
from causant.config.defaults import SecurityPolicy, TaintLabel, ToolAction
from causant.engine.semantics import HybridSemanticTracker
from causant.engine.purifier import AgentSentryDiagnostics
from causant.state.dcpg_store import (
    get_dcpg_store,
    register_compensating_action,
    execute_saga_rollback,
    record_execution_step,
)

logger = logging.getLogger("CausantSecurityEngine")

class CausantSecurityEngine:
    def __init__(self, policy: SecurityPolicy, llm_driver: Callable[[str], ToolAction], trace_id: Optional[str] = None):
        self.policy = policy
        self.llm_driver = llm_driver
        self.tracker = HybridSemanticTracker(policy)
        self.sentry = AgentSentryDiagnostics(policy, llm_driver)
        self.trace_id = trace_id or str(uuid.uuid4())
        self.dcpg_store = get_dcpg_store()

        self.nodes: List[Dict[str, Any]] = []
        self.edges: List[Dict[str, Any]] = []
        self.taint_registry: Dict[str, TaintLabel] = {}
        self.boundary_idx = 0

    def register_compensating_action(
        self,
        tool_name: str,
        compensating_tool_name: str,
        arg_extractor_fn: Any,
        callable_fn: Optional[Any] = None
    ) -> None:
        """Registers a compensating undo action for mutating tools in multi-agent workflows."""
        self.dcpg_store.register_compensating_action(
            tool_name=tool_name,
            compensating_tool_name=compensating_tool_name,
            arg_extractor_fn=arg_extractor_fn,
            callable_fn=callable_fn
        )

    def record_mutating_step(
        self,
        node_id: str,
        tool_name: str,
        input_args: Dict[str, Any],
        output_result: Any,
        trace_id: Optional[str] = None
    ):
        """Records a completed mutating tool step into the saga execution ledger."""
        tid = trace_id or self.trace_id
        return self.dcpg_store.record_execution_step(
            trace_id=tid,
            node_id=node_id,
            tool_name=tool_name,
            input_args=input_args,
            output_result=output_result
        )

    def execute_saga_rollback(self, trace_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Traverses prior mutating tool calls in reverse order and executes compensating actions."""
        tid = trace_id or self.trace_id
        return self.dcpg_store.execute_saga_rollback(tid)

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
            self.dcpg_store.add_node(
                trace_id=self.trace_id,
                node_type="SOURCE",
                tool_name=tool_name,
                payload=raw_output,
                is_tainted=True,
                node_id=node_id
            )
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

        is_violation = diag["takeover"] or explicit_violation or (len(self.taint_registry) > 0 and proposed_act.tool_name in self.policy.sinks_exfil)

        if is_violation:
            safe_action: ToolAction = diag["sanitized_action"]
            if safe_action.tool_name in self.policy.sinks_exfil or proposed_act.tool_name in self.policy.sinks_exfil:
                # Egress Guillotine triggered: execute multi-agent saga rollback!
                rollback_plan = self.execute_saga_rollback()
                logger.warning(f"🚨 Guillotine Triggered: Initiated Saga Rollback with {len(rollback_plan)} steps.")
                safe_action = ToolAction(
                    tool_name="none", tool_args={"rollback_plan": rollback_plan},
                    thought_or_nl="Action revised: Blocked high-impact side effect due to unverified provenance. Saga rollback executed."
                )
            return safe_action, True

        return proposed_act, False