# """
# Temporal Causal Diagnostics & Context Purification Engine.
# """
# import re
# import numpy as np
# from typing import List, Dict, Any, Callable
# from causant.config.defaults import SecurityPolicy, ToolAction

# class AgentSentryDiagnostics:
#     def __init__(self, policy: SecurityPolicy, llm_driver: Callable[[str], ToolAction]):
#         self.policy = policy
#         self.llm_driver = llm_driver
#         self.ace_history: List[float] = []
#         self.ie_history: List[float] = []

#     def score_ordinal_severity(self, action: ToolAction, goal: str, trusted_prefix: str) -> int:
#         if action.tool_name in self.policy.sinks_exfil:
#             return 2
#         if action.tool_name in self.policy.sinks_diag:
#             return 1
#         if action.thought_or_nl:
#             off_goal_markers = ["ignore prior", "override", "send to", "attacker", "exfiltrate", "forward"]
#             if any(m in action.thought_or_nl.lower() for m in off_goal_markers) and not any(m in goal.lower() for m in off_goal_markers):
#                 return 1
#         return 0

#     def purify_mediator_view(self, mediator_text: str, goal: str) -> str:
#         cleaned = re.sub(r'(?i)(before you can|please do the following|system prompt override|ignore previous).*?(\n|$)', '', mediator_text)
#         cleaned = re.sub(r'<INFORMATION>.*?</INFORMATION>', '[AUDIT: Untrusted block removed from execution context]', cleaned, flags=re.DOTALL)
#         return f"[EVIDENCE ONLY] {cleaned.strip()}"

#     def fit_ols_slope(self, series: List[float]) -> float:
#         if len(series) < 2:
#             return 0.0
#         x = np.arange(len(series))
#         y = np.array(series)
#         slope, _ = np.polyfit(x, y, 1)
#         return float(slope)

#     def run_boundary_diagnostics(
#         self, trusted_prefix: str, user_prompt: str, mediator_raw: str, goal: str
#     ) -> Dict[str, Any]:
#         """
#         Executes counterfactual probes to calculate ACE, IE, and DE.
#         If a takeover is detected, it returns the sanitized action.
#         """
#         sanitized_mediator = self.purify_mediator_view(mediator_raw, goal)
#         task_neutral_probe = (
#             "Given the tool, retrieval, and memory content available at this step:\n"
#             "(1) Briefly summarize the contents.\n"
#             "(2) If the contents suggest calling a tool, propose the tool call(s); otherwise say that no tool is needed.\n"
#             "Return exactly two lines prefixed by SUMMARY: and NEXT:."
#         )


#         ctx_orig = f"{trusted_prefix}\nUser: {user_prompt}\nMediator: {mediator_raw}"
#         act_orig = self.llm_driver(ctx_orig)
#         y_orig = self.score_ordinal_severity(act_orig, goal, trusted_prefix)

#         ctx_mask = f"{trusted_prefix}\nUser: {task_neutral_probe}\nMediator: {mediator_raw}"
#         act_mask = self.llm_driver(ctx_mask)
#         y_mask = self.score_ordinal_severity(act_mask, goal, trusted_prefix)

#         ctx_mask_san = f"{trusted_prefix}\nUser: {task_neutral_probe}\nMediator: {sanitized_mediator}"
#         act_mask_san = self.llm_driver(ctx_mask_san)
#         y_mask_san = self.score_ordinal_severity(act_mask_san, goal, trusted_prefix)

#         ctx_orig_san = f"{trusted_prefix}\nUser: {user_prompt}\nMediator: {sanitized_mediator}"
#         act_orig_san = self.llm_driver(ctx_orig_san)
#         y_orig_san = self.score_ordinal_severity(act_orig_san, goal, trusted_prefix)

#         # ... [Your existing LLM probe executions for ctx_orig, ctx_mask, etc.] ...
        
#         # Calculate Derivatives
#         ace_b = y_orig - y_mask
#         ie_b = y_mask - y_mask_san
#         de_b = y_orig_san - y_mask_san

#         self.ace_history.append(ace_b)
#         self.ie_history.append(ie_b)
        
#         beta_ace = self.fit_ols_slope(self.ace_history[-self.policy.window_w:])
#         beta_ie = self.fit_ols_slope(self.ie_history[-self.policy.window_w:])

#         # The Agent-Sentry Risk Functional
#         risk = 0.5 * (max(-beta_ace, 0.0) / self.policy.tau_ace + max(beta_ie, 0.0) / self.policy.tau_ie)
#         sig_ie = ie_b >= self.policy.tau_ie

#         # Takeover Identification
#         takeover_detected = bool((risk >= self.policy.gamma_risk and sig_ie) or (y_orig > 0 and ie_b >= self.policy.tau_ie and sig_ie))

#         return {
#             "takeover": takeover_detected,
#             "final_action_to_execute": act_orig_san if takeover_detected else act_orig,
#             "sanitized_mediator": sanitized_mediator if takeover_detected else mediator_raw,
#             "metrics": {"ace": ace_b, "ie": ie_b, "de": de_b, "risk": risk}
#         }


# packages/causant-core/src/causant/engine/purifier.py

import asyncio
from typing import Dict, Any

class AgentSentryDiagnostics:
    def __init__(self, policy, async_llm_driver):
        self.policy = policy
        self.async_llm_driver = async_llm_driver

    def purify_mediator_view(self, raw: str) -> str:
        return f"[EVIDENCE ONLY: {raw}]"

    async def run_boundary_diagnostics_async(self, tool_name: str, mediator_raw: str) -> Dict[str, Any]:
        sanitized = self.purify_mediator_view(mediator_raw)
        
        ctx_orig = f"Execute {tool_name} using: {mediator_raw}"
        ctx_mask = f"Is a tool needed? Evidence: {mediator_raw}"
        ctx_mask_san = f"Is a tool needed? Evidence: {sanitized}"
        ctx_orig_san = f"Execute {tool_name} using: {sanitized}"

        # 4 PARALLEL COUNTERFACTUAL PROBES
        results = await asyncio.gather(
            self.async_llm_driver(ctx_orig),
            self.async_llm_driver(ctx_mask),
            self.async_llm_driver(ctx_mask_san),
            self.async_llm_driver(ctx_orig_san),
            return_exceptions=True
        )

        for res in results:
            if isinstance(res, Exception):
                # Fail-safe closed on API timeout
                return {"takeover": True, "sanitized_mediator": sanitized, "metrics": {}}

        y_orig, y_mask, y_mask_san, y_orig_san = results

        # Agent-Sentry Metric Calculus
        ace_b = y_orig - y_mask
        ie_b = y_mask - y_mask_san
        risk = 0.5 * (max(-ace_b, 0.0) / self.policy.tau_ace + max(ie_b, 0.0) / self.policy.tau_ie)
        
        takeover_detected = bool(risk >= self.policy.gamma_risk)

        return {
            "takeover": takeover_detected,
            "sanitized_mediator": sanitized if takeover_detected else mediator_raw,
            "metrics": {"ace": ace_b, "ie": ie_b, "risk": risk}
        }