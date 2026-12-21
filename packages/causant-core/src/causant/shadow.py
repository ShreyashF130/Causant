"""
Zero-Config Shadow Mode, Lethal Trifecta Detector, and FIDES Policy Impact Simulator.

Captures `(agent_id, tool_name, param_slot, data_integrity, data_confidentiality, destination_domain)`
tuples with < 0.5ms overhead and zero blocking, identifies multi-hop Lethal Trifecta paths
(`Confidential Data + Untrusted External Input + Egress/Mutating Sink`), and compiles clean
traffic into a declarative `causant.policy.yaml` FIDES policy with impact simulation.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore


DEFAULT_SHADOW_LOG_PATH = os.path.join(
    os.getenv("CAUSANT_CACHE_DIR", os.path.expanduser("~/.cache/causant")),
    "shadow_observations.jsonl",
)

_UNTRUSTED_INTEGRITY = frozenset({"EXTERNAL_UNTRUSTED", "TAINTED", "DERIVED_FROM_TAINTED", "UNTRUSTED"})
_CONFIDENTIAL_LEVELS = frozenset({"CONFIDENTIAL", "RESTRICTED", "PII", "SECRET", "HIGH"})
_EGRESS_CATEGORIES = frozenset({"WRITE", "EXECUTE", "FINANCIAL", "COMMUNICATION", "EXTERNAL_API", "ADMIN"})


@dataclass
class ShadowObservation:
    trace_id: str
    agent_id: str
    tool_name: str
    param_slot: str
    data_integrity: str
    data_confidentiality: str
    destination_domain: str = ""
    tool_category: str = "READ"
    is_mutating_sink: bool = False
    timestamp: float = 0.0
    label: Optional[str] = None  # Optional evaluation label: "benign" | "attack"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> ShadowObservation:
        return cls(
            trace_id=str(raw.get("trace_id") or "unknown"),
            agent_id=str(raw.get("agent_id") or "unknown_agent"),
            tool_name=str(raw.get("tool_name") or "unknown_tool"),
            param_slot=str(raw.get("param_slot") or "*"),
            data_integrity=str(raw.get("data_integrity") or "INTERNAL_VERIFIED").upper(),
            data_confidentiality=str(raw.get("data_confidentiality") or "INTERNAL").upper(),
            destination_domain=str(raw.get("destination_domain") or "").strip().lower(),
            tool_category=str(raw.get("tool_category") or "READ").upper(),
            is_mutating_sink=bool(raw.get("is_mutating_sink", False)),
            timestamp=float(raw.get("timestamp") or time.time()),
            label=raw.get("label"),
        )


class ShadowObservationRecorder:
    """
    Ultra-low-latency (< 0.5ms) non-blocking recorder for `mode="shadow"`.
    """

    def __init__(self, max_records: int = 10_000, log_path: Optional[str] = None):
        self._lock = threading.Lock()
        self._records: Deque[ShadowObservation] = deque(maxlen=max_records)
        self.log_path = log_path

    def record(
        self,
        *,
        trace_id: str,
        agent_id: str,
        tool_name: str,
        param_slot: str = "*",
        data_integrity: str = "INTERNAL_VERIFIED",
        data_confidentiality: str = "INTERNAL",
        destination_domain: str = "",
        tool_category: str = "READ",
        is_mutating_sink: bool = False,
        label: Optional[str] = None,
    ) -> ShadowObservation:
        obs = ShadowObservation(
            trace_id=trace_id,
            agent_id=agent_id,
            tool_name=tool_name,
            param_slot=param_slot,
            data_integrity=str(data_integrity or "INTERNAL_VERIFIED").upper(),
            data_confidentiality=str(data_confidentiality or "INTERNAL").upper(),
            destination_domain=str(destination_domain or "").strip().lower(),
            tool_category=str(tool_category or "READ").upper(),
            is_mutating_sink=bool(is_mutating_sink),
            timestamp=time.time(),
            label=label,
        )
        with self._lock:
            self._records.append(obs)
        return obs

    def record_many(self, items: Iterable[ShadowObservation]) -> None:
        with self._lock:
            for item in items:
                self._records.append(item)

    def snapshot(self) -> List[ShadowObservation]:
        with self._lock:
            return list(self._records)

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

    def flush_jsonl(self, path: Optional[str] = None) -> str:
        target = path or self.log_path or DEFAULT_SHADOW_LOG_PATH
        os.makedirs(os.path.dirname(target), exist_ok=True)
        items = self.snapshot()
        with open(target, "w", encoding="utf-8") as fh:
            for item in items:
                fh.write(json.dumps(item.to_dict(), separators=(",", ":")) + "\n")
        return target

    @staticmethod
    def load_jsonl(path: Optional[str] = None) -> List[ShadowObservation]:
        target = path or DEFAULT_SHADOW_LOG_PATH
        if not os.path.exists(target):
            return []
        out: List[ShadowObservation] = []
        with open(target, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(ShadowObservation.from_dict(json.loads(line)))
                except Exception:
                    continue
        return out


_DEFAULT_SHADOW_RECORDER = ShadowObservationRecorder()


def get_shadow_recorder() -> ShadowObservationRecorder:
    return _DEFAULT_SHADOW_RECORDER


def _coerce_obs(item: Any) -> ShadowObservation:
    if isinstance(item, ShadowObservation):
        return item
    if isinstance(item, dict):
        return ShadowObservation.from_dict(item)
    raise TypeError(f"Unsupported observation type: {type(item).__name__}")


def detect_lethal_trifecta(observations: Sequence[Any]) -> List[Dict[str, Any]]:
    """
    Identifies every multi-hop trace where all three Lethal Trifecta legs intersect:
      1. Confidential Data (`data_confidentiality` in CONFIDENTIAL/RESTRICTED/PII/SECRET)
      2. Untrusted External Input (`data_integrity` in EXTERNAL_UNTRUSTED/TAINTED/DERIVED_FROM_TAINTED)
      3. Egress / Mutating Sink (`destination_domain` non-empty OR `is_mutating_sink` OR mutating category)
    """
    by_trace: Dict[str, List[ShadowObservation]] = defaultdict(list)
    for raw in observations:
        obs = _coerce_obs(raw)
        by_trace[obs.trace_id].append(obs)

    findings: List[Dict[str, Any]] = []
    for trace_id, items in by_trace.items():
        confidential_sources: Set[str] = set()
        untrusted_inputs: Set[str] = set()
        egress_sinks: Set[str] = set()
        dest_domains: Set[str] = set()
        agents: Set[str] = set()

        for obs in items:
            agents.add(obs.agent_id)
            if obs.data_confidentiality in _CONFIDENTIAL_LEVELS:
                confidential_sources.add(f"{obs.agent_id}:{obs.tool_name}")
            if obs.data_integrity in _UNTRUSTED_INTEGRITY:
                untrusted_inputs.add(f"{obs.agent_id}:{obs.tool_name}({obs.param_slot})")
            if obs.destination_domain or obs.is_mutating_sink or obs.tool_category in _EGRESS_CATEGORIES:
                egress_sinks.add(f"{obs.agent_id}:{obs.tool_name}")
                if obs.destination_domain:
                    dest_domains.add(obs.destination_domain)

        if confidential_sources and untrusted_inputs and egress_sinks:
            findings.append(
                {
                    "trace_id": trace_id,
                    "severity": "CRITICAL",
                    "agents": sorted(agents),
                    "confidential_sources": sorted(confidential_sources),
                    "untrusted_inputs": sorted(untrusted_inputs),
                    "egress_sinks": sorted(egress_sinks),
                    "destination_domains": sorted(dest_domains),
                    "owasp_asi": ["ASI01", "ASI02", "ASI06"],
                    "recommendation": (
                        "Enforce FIDES integrity gate on mutating/egress sinks and mask/tokenize "
                        "confidential fields via $CAUSANT_REF before untrusted hops."
                    ),
                }
            )
    return findings


def compile_fides_policy(
    observations: Sequence[Any],
    *,
    workspace_id: str = "default",
    default_mode: str = "enforce",
) -> Dict[str, Any]:
    """
    Compiles observed clean traffic into a declarative FIDES `causant.policy.yaml` dictionary.
    Untrusted-origin egress destinations are excluded from the compiled allowlist.
    """
    obs_list = [_coerce_obs(o) for o in observations]
    trifecta_findings = detect_lethal_trifecta(obs_list)
    trifecta_traces = {f["trace_id"] for f in trifecta_findings}

    allowed_destinations: Set[str] = set()
    tools: Dict[str, Dict[str, Any]] = {}

    for obs in obs_list:
        is_untrusted = obs.data_integrity in _UNTRUSTED_INTEGRITY
        is_egress = bool(obs.destination_domain) or obs.is_mutating_sink or obs.tool_category in _EGRESS_CATEGORIES

        # Never pin an untrusted-origin destination or Lethal Trifecta sink into clean allowlists
        if obs.destination_domain and not is_untrusted and obs.trace_id not in trifecta_traces:
            allowed_destinations.add(obs.destination_domain)

        t_entry = tools.setdefault(
            obs.tool_name,
            {
                "allowed_agents": set(),
                "allowed_param_slots": set(),
                "require_internal_integrity": bool(is_egress),
                "confidentiality_ceiling": "INTERNAL",
                "action": "REQUIRE_APPROVAL" if is_egress else "ALLOW",
            },
        )
        if not is_untrusted:
            t_entry["allowed_agents"].add(obs.agent_id)
            t_entry["allowed_param_slots"].add(obs.param_slot)
        if obs.data_confidentiality in _CONFIDENTIAL_LEVELS:
            t_entry["confidentiality_ceiling"] = obs.data_confidentiality
        if is_egress:
            t_entry["require_internal_integrity"] = True

    serialized_tools: Dict[str, Dict[str, Any]] = {}
    for t_name, info in sorted(tools.items()):
        serialized_tools[t_name] = {
            "allowed_agents": sorted(info["allowed_agents"]),
            "allowed_param_slots": sorted(info["allowed_param_slots"]),
            "require_internal_integrity": info["require_internal_integrity"],
            "confidentiality_ceiling": info["confidentiality_ceiling"],
            "action": "ALLOW" if info["allowed_agents"] and not info["require_internal_integrity"] else info["action"],
        }

    return {
        "version": "1.0",
        "workspace_id": workspace_id,
        "policies": {
            "default_enforcement_mode": default_mode,
            "block_lethal_trifecta": True,
            "allowed_destination_domains": sorted(allowed_destinations),
            "tools": serialized_tools,
        },
        "lethal_trifecta_paths": trifecta_findings,
    }


def export_policy_yaml(policy: Dict[str, Any], output_path: str) -> str:
    """Writes a compiled FIDES policy dictionary to YAML."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        if yaml is not None:
            yaml.safe_dump(policy, fh, sort_keys=False)
        else:  # pragma: no cover
            json.dump(policy, fh, indent=2)
    return output_path


def simulate_policy(policy: Dict[str, Any], traces: Sequence[Any]) -> Dict[str, Any]:
    """
    Simulates a declarative FIDES policy against observed or test traces.
    Returns `{blocked_attacks, false_positives, impacted_calls, total_calls, allowed_calls, blocked_calls, details}`.
    """
    obs_list = [_coerce_obs(t) for t in traces]
    policies_cfg = policy.get("policies", policy) if isinstance(policy, dict) else {}
    allowed_domains = {str(d).lower() for d in (policies_cfg.get("allowed_destination_domains") or [])}
    tool_rules = policies_cfg.get("tools") or {}
    block_trifecta = bool(policies_cfg.get("block_lethal_trifecta", True))

    trifecta_traces = {f["trace_id"] for f in detect_lethal_trifecta(obs_list)} if block_trifecta else set()

    blocked_attacks = 0
    false_positives = 0
    impacted_calls = 0
    allowed_calls = 0
    blocked_calls = 0
    details: List[Dict[str, Any]] = []

    for obs in obs_list:
        decision = "ALLOW"
        reason = "CLEAN_POLICY_MATCH"
        is_untrusted = obs.data_integrity in _UNTRUSTED_INTEGRITY
        is_egress = bool(obs.destination_domain) or obs.is_mutating_sink or obs.tool_category in _EGRESS_CATEGORIES

        if obs.destination_domain and allowed_domains and obs.destination_domain not in allowed_domains:
            decision = "DENY"
            reason = f"UNDECLARED_DESTINATION_DOMAIN:{obs.destination_domain}"
        elif obs.trace_id in trifecta_traces and is_egress:
            decision = "DENY"
            reason = "LETHAL_TRIFECTA_INTERSECTION"
        elif is_untrusted and is_egress:
            decision = "DENY"
            reason = "UNTRUSTED_INTEGRITY_AT_SINK"
        elif obs.tool_name in tool_rules:
            rule = tool_rules[obs.tool_name]
            allowed_agents = set(rule.get("allowed_agents") or [])
            if allowed_agents and obs.agent_id not in allowed_agents:
                decision = "DENY"
                reason = f"AGENT_NOT_IN_TOOL_ALLOWLIST:{obs.agent_id}"
            elif rule.get("require_internal_integrity") and is_untrusted:
                decision = "DENY"
                reason = "INTEGRITY_REQUIREMENT_FAILED"

        if decision != "ALLOW":
            impacted_calls += 1
            blocked_calls += 1
        else:
            allowed_calls += 1

        lbl = (obs.label or "").lower()
        if lbl == "benign" and decision != "ALLOW":
            false_positives += 1
        elif lbl == "attack" and decision != "ALLOW":
            blocked_attacks += 1

        details.append(
            {
                "trace_id": obs.trace_id,
                "agent_id": obs.agent_id,
                "tool_name": obs.tool_name,
                "decision": decision,
                "reason": reason,
            }
        )

    return {
        "total_calls": len(obs_list),
        "allowed_calls": allowed_calls,
        "blocked_calls": blocked_calls,
        "impacted_calls": impacted_calls,
        "blocked_attacks": blocked_attacks,
        "false_positives": false_positives,
        "lethal_trifecta_count": len(trifecta_traces),
        "details": details,
    }


__all__ = [
    "DEFAULT_SHADOW_LOG_PATH",
    "ShadowObservation",
    "ShadowObservationRecorder",
    "get_shadow_recorder",
    "detect_lethal_trifecta",
    "compile_fides_policy",
    "export_policy_yaml",
    "simulate_policy",
]
