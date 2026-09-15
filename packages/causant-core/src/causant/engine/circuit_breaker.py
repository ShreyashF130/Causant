import time
import hashlib
import logging
from typing import Dict, Tuple

logger = logging.getLogger("causant.circuit_breaker")

class ToolCircuitBreaker:
    """
    In-process sliding-window circuit breaker.
    Prevents agent infinite retry loops, duplicate ONNX model execution,
    and telemetry egress flooding.
    """
    def __init__(self, failure_threshold: int = 3, cooldown_seconds: float = 30.0):
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        
        # Key: (session_id, tool_name) -> Value: {"failures": int, "tripped_at": float, "suppressed_count": int}
        self._states: Dict[Tuple[str, str], dict] = {}

    def _get_key(self, session_id: str, tool_name: str) -> Tuple[str, str]:
        return (session_id, tool_name)

    def is_tripped(self, session_id: str, tool_name: str) -> Tuple[bool, int]:
        """
        Checks if a tool execution loop is currently tripped for this session.
        Returns (is_tripped, suppressed_count).
        """
        key = self._get_key(session_id, tool_name)
        now = time.time()
        
        state = self._states.get(key)
        if not state:
            return False, 0

        if state["failures"] >= self.failure_threshold:
            # Check if cooldown has expired
            if now - state["tripped_at"] < self.cooldown_seconds:
                state["suppressed_count"] += 1
                return True, state["suppressed_count"]
            else:
                # Reset circuit after cooldown
                del self._states[key]
                return False, 0
                
        return False, 0

    def record_failure(self, session_id: str, tool_name: str):
        """Records a quarantined/malicious execution attempt."""
        key = self._get_key(session_id, tool_name)
        now = time.time()
        
        if key not in self._states:
            self._states[key] = {"failures": 1, "tripped_at": 0.0, "suppressed_count": 0}
        else:
            self._states[key]["failures"] += 1

        if self._states[key]["failures"] >= self.failure_threshold and self._states[key]["tripped_at"] == 0.0:
            self._states[key]["tripped_at"] = now
            logger.critical(
                f"[Causant CircuitBreaker] TRIPPED for tool '{tool_name}' in session '{session_id}'. "
                f"Halting retry storm."
            )

    def record_success(self, session_id: str, tool_name: str):
        """Resets the failure counter on a valid, uncompromised invocation."""
        key = self._get_key(session_id, tool_name)
        if key in self._states and self._states[key]["failures"] < self.failure_threshold:
            del self._states[key]









# # USER SIDE IMPLEMENTATION:

# from causant.engine.circuit_breaker import ToolCircuitBreaker
# import hashlib

# class CausantClient:
#     def __init__(self, enforcement_mode: str = None):
#         self.circuit_breaker = ToolCircuitBreaker(failure_threshold=3, cooldown_seconds=30.0)
#         # ... [remaining initialization logic] ...

#     def intercept_and_evaluate(self, session_id: str, tool_name: str, raw_payload: str) -> str:
#         # 1. Fast Check: Has this tool exceeded safe retry limits in this session?
#         is_tripped, suppressed_count = self.circuit_breaker.is_tripped(session_id, tool_name)
#         if is_tripped:
#             # Emit telemetry only on milestones (1st trip, 10th, 50th suppressed) to save network egress
#             if suppressed_count in [1, 10, 50, 100]:
#                 if self.cloud_emitter:
#                     self.cloud_emitter.enqueue_telemetry({
#                         "session_id": session_id,
#                         "tool_name": tool_name,
#                         "payload_hash": hashlib.sha256(raw_payload.encode()).hexdigest(),
#                         "is_blocked": True,
#                         "suppressed_retries": suppressed_count,
#                         "event_type": "CIRCUIT_BREAKER_ACTIVE"
#                     })

#             # Force a terminal rejection message so the orchestrator halts immediately
#             return (
#                 f"SYSTEM ERROR (SECURITY LOCKOUT): Tool '{tool_name}' has repeatedly failed security "
#                 f"validation and is locked out for 30s. DO NOT RETRY THIS ACTION."
#             )

#         # 2. Run Local ONNX / NeuroTaint Inference
#         is_tainted = self._evaluate_payload_internal(raw_payload)

#         # 3. Update Circuit Breaker State
#         if is_tainted:
#             self.circuit_breaker.record_failure(session_id, tool_name)
#         else:
#             self.circuit_breaker.record_success(session_id, tool_name)

#         # 4. Apply Enforcement Policy (OBSERVE / SANITIZE / BLOCK)
#         # ... [enforcement resolution logic] ...