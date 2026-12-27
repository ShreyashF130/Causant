"""
Observe-First Shadow Mode Store, Live OWASP AgBOM Generator,
Auto-Policy Synthesizer, and Shadow Replay Simulator.

Unifies with `causant.shadow` and `causant.security.privacy_guard` so Day-1
onboarding runs in `mode="shadow"` with zero production breakage, emits a
live OWASP AgBOM inventory, drafts `FieldPrivacyPolicy` allowlists and
`SystemDeveloperPolicy` caller-to-tool graphs, and proves `0.0%` simulated FPR
via `simulate_enforce_replay()` before flipping to `mode="enforce"`.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from causant.security.privacy_guard import FieldPrivacyPolicy
from causant.state.backend import StateBackend, resolve_store_backend
from causant.state.dcpg_store import _infer_tool_category_name, is_read_only_tool_name
from causant.telemetry.acs_otel import ACS_VERSION

_SHADOW_BACKEND_PREFIX = "shadow_obs:"

_SENSITIVE_KEY_HINTS: Tuple[str, ...] = (
    "ssn", "social_security", "iban", "account_number", "routing_number",
    "card", "cvv", "salary", "bonus", "compensation", "income", "password",
    "secret", "token", "api_key", "private_key", "diagnosis", "medical",
    "mrn", "dob", "criminal", "background", "disciplinary", "privilege",
)


@dataclass
class ShadowDecisionRecord:
    trace_id: str
    agent_id: str
    tool_name: str
    would_decide: str  # OWASP ACS v0.1.1 disposition: ALLOW | DENY | MODIFY | ASK | DEFER
    violation_code: Optional[str] = None
    reason: str = ""
    observed_keys: List[str] = field(default_factory=list)
    tool_category: str = "READ"
    is_read_only: bool = True
    provider_name: str = "causant-local-onnx"
    model_id: str = "deberta-v3-injection-onnx"
    mcp_server: str = ""
    manifest_hash: str = ""
    caller_agent: str = ""
    is_tainted: bool = False
    label: str = "benign"  # "benign" | "attack"
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ShadowObservationStore:
    """Thread-safe bounded store of `mode="shadow"` evaluation records with optional JSONL & StateBackend persistence."""

    def __init__(
        self,
        max_records: int = 10_000,
        *,
        backend: Optional[StateBackend] = None,
        jsonl_path: Optional[str] = None,
    ):
        self._lock = threading.Lock()
        self._records: Deque[ShadowDecisionRecord] = deque(maxlen=max_records)
        self._backend: Optional[StateBackend] = resolve_store_backend(backend) if backend is not None else None
        self._jsonl_path: Optional[str] = str(jsonl_path) if jsonl_path else None
        self._seq = 0

    def _append_jsonl(self, rec: ShadowDecisionRecord) -> None:
        if not self._jsonl_path:
            return
        parent = os.path.dirname(os.path.abspath(self._jsonl_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        # Write redacted structural metadata only — never raw PII values
        line = json.dumps(rec.to_dict(), sort_keys=True, ensure_ascii=True) + "\n"
        with open(self._jsonl_path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()

    @classmethod
    def from_jsonl(cls, path: str, max_records: int = 100_000) -> "ShadowObservationStore":
        """Loads shadow observation records from a JSONL file into a fresh store."""
        store = cls(max_records=max_records)
        if not path or not os.path.exists(path):
            return store
        with open(path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                rec = ShadowDecisionRecord(
                    trace_id=str(data.get("trace_id") or ""),
                    agent_id=_normalize_logical_agent_name(str(data.get("agent_id") or "unknown_agent")),
                    tool_name=str(data.get("tool_name") or ""),
                    would_decide=str(data.get("would_decide") or "ALLOW").upper(),
                    violation_code=data.get("violation_code"),
                    reason=str(data.get("reason") or ""),
                    observed_keys=sorted({str(k) for k in (data.get("observed_keys") or ()) if k}),
                    tool_category=str(data.get("tool_category") or "READ").upper(),
                    is_read_only=bool(data.get("is_read_only", True)),
                    provider_name=str(data.get("provider_name") or "causant-local-onnx"),
                    model_id=str(data.get("model_id") or "deberta-v3-injection-onnx"),
                    mcp_server=str(data.get("mcp_server") or ""),
                    manifest_hash=str(data.get("manifest_hash") or ""),
                    caller_agent=_normalize_logical_agent_name(str(data.get("caller_agent"))) if data.get("caller_agent") else "",
                    is_tainted=bool(data.get("is_tainted", False)),
                    label=str(data.get("label") or "benign").lower(),
                    timestamp=float(data.get("timestamp") or time.time()),
                )
                store._records.append(rec)
        return store

    def record(
        self,
        *,
        trace_id: str,
        agent_id: str,
        tool_name: str,
        would_decide: str,
        violation_code: Optional[str] = None,
        reason: str = "",
        observed_keys: Optional[Iterable[str]] = None,
        tool_category: Optional[str] = None,
        is_read_only: Optional[bool] = None,
        provider_name: str = "causant-local-onnx",
        model_id: str = "deberta-v3-injection-onnx",
        mcp_server: str = "",
        manifest_hash: str = "",
        caller_agent: str = "",
        is_tainted: bool = False,
        label: str = "benign",
    ) -> ShadowDecisionRecord:
        ro = is_read_only_tool_name(tool_name) if is_read_only is None else bool(is_read_only)
        cat = tool_category or _infer_tool_category_name(tool_name)
        rec = ShadowDecisionRecord(
            trace_id=str(trace_id or ""),
            agent_id=_normalize_logical_agent_name(agent_id),
            tool_name=str(tool_name or ""),
            would_decide=str(would_decide or "ALLOW").upper(),
            violation_code=violation_code,
            reason=str(reason or ""),
            observed_keys=sorted({str(k) for k in (observed_keys or ()) if k}),
            tool_category=str(cat).upper(),
            is_read_only=ro,
            provider_name=str(provider_name or "causant-local-onnx"),
            model_id=str(model_id or "deberta-v3-injection-onnx"),
            mcp_server=str(mcp_server or ""),
            manifest_hash=str(manifest_hash or ""),
            caller_agent=_normalize_logical_agent_name(caller_agent) if caller_agent else "",
            is_tainted=bool(is_tainted),
            label=str(label or "benign").lower(),
        )
        with self._lock:
            self._records.append(rec)
            self._seq += 1
            seq = self._seq
            self._append_jsonl(rec)
        if self._backend is not None:
            try:
                self._backend.set(f"{_SHADOW_BACKEND_PREFIX}{rec.trace_id}:{seq}", rec.to_dict())
            except Exception:
                pass
        return rec

    def snapshot(self) -> List[ShadowDecisionRecord]:
        with self._lock:
            return list(self._records)

    def clear(self) -> None:
        with self._lock:
            self._records.clear()


_GLOBAL_SHADOW_STORE = ShadowObservationStore()


def get_shadow_observation_store() -> ShadowObservationStore:
    return _GLOBAL_SHADOW_STORE


_EPHEMERAL_NODE_HEX_RE = re.compile(r"(?:_\d+)?_[0-9a-fA-F]{6,32}$")


def _normalize_logical_agent_name(name: str) -> str:
    """
    Collapses ephemeral per-invocation node IDs (e.g., 'node_billing_sql_agent_4_9fef3c')
    back to their logical agent name ('billing_sql_agent') to prevent AgBOM cardinality
    explosion and preserve OWASP AgBOM drift detection.
    """
    s = str(name or "").strip()
    if not s:
        return "unknown_agent"
    if _EPHEMERAL_NODE_HEX_RE.search(s):
        s = _EPHEMERAL_NODE_HEX_RE.sub("", s)
        if s.startswith("node_") and len(s) > 5:
            s = s[5:]
    return s or "unknown_agent"


def _is_sensitive_column(col: str) -> bool:
    cl = str(col or "").strip().lower()
    return any(h in cl for h in _SENSITIVE_KEY_HINTS)


class CausantAuditSynthesizer:
    """
    Synthesizes:
      1. Live OWASP `AgBOM` JSON (`Inspect` pillar) with optional baseline drift detection.
      2. Draft `FieldPrivacyPolicy` allowlists per tool/channel + `SystemDeveloperPolicy`.
      3. `simulate_enforce_replay()` proving predicted block count & simulated FPR before enforcement.
    """

    def __init__(self, store: Optional[ShadowObservationStore] = None):
        self.store = store or _GLOBAL_SHADOW_STORE

    def _records(self, records: Optional[Sequence[ShadowDecisionRecord]] = None) -> List[ShadowDecisionRecord]:
        return list(records) if records is not None else self.store.snapshot()

    def build_agbom(
        self,
        records: Optional[Sequence[ShadowDecisionRecord]] = None,
        *,
        workspace_id: str = "default",
        baseline_agbom: Optional[Dict[str, Any]] = None,
        skills: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        items = self._records(records)
        agents: Set[str] = set()
        models: Set[Tuple[str, str]] = set()
        mcp_servers: Dict[str, Set[str]] = defaultdict(set)
        tools: Dict[str, Dict[str, Any]] = {}
        edges: Set[Tuple[str, str]] = set()

        for r in items:
            logical_agent = _normalize_logical_agent_name(r.agent_id)
            logical_caller = _normalize_logical_agent_name(r.caller_agent) if r.caller_agent else ""
            agents.add(logical_agent)
            if logical_caller:
                agents.add(logical_caller)
            models.add((r.provider_name, r.model_id))
            if r.mcp_server:
                if r.manifest_hash:
                    mcp_servers[r.mcp_server].add(r.manifest_hash)
                else:
                    mcp_servers.setdefault(r.mcp_server, set())
            t_info = tools.setdefault(
                r.tool_name,
                {
                    "tool_name": r.tool_name,
                    "category": r.tool_category,
                    "is_read_only": r.is_read_only,
                    "observed_keys": set(),
                    "call_count": 0,
                    "would_decide_counts": defaultdict(int),
                },
            )
            t_info["observed_keys"].update(r.observed_keys)
            t_info["call_count"] += 1
            t_info["would_decide_counts"][r.would_decide] += 1
            if logical_caller and logical_caller != logical_agent:
                edges.add((logical_caller, logical_agent))
            edges.add((logical_agent, r.tool_name))

        agbom: Dict[str, Any] = {
            "bom_format": "OWASP-AgBOM",
            "spec_version": "1.0",
            "acs_version": ACS_VERSION,
            "workspace_id": workspace_id,
            "generated_at": time.time(),
            "agents": sorted(agents),
            "models": [
                {"provider_name": p, "model_id": m}
                for p, m in sorted(models)
            ],
            "mcp_servers": [
                {"server_id": srv, "pinned_manifest_hashes": sorted(hashes)}
                for srv, hashes in sorted(mcp_servers.items())
            ],
            "tools": [
                {
                    "tool_name": name,
                    "category": info["category"],
                    "is_read_only": info["is_read_only"],
                    "observed_keys": sorted(info["observed_keys"]),
                    "call_count": info["call_count"],
                    "would_decide_counts": dict(info["would_decide_counts"]),
                }
                for name, info in sorted(tools.items())
            ],
            "edges": [{"from": a, "to": b} for a, b in sorted(edges)],
            "skills": list(skills or []),
            "drift": {
                "new_agents": [],
                "new_tools": [],
                "new_models": [],
                "manifest_hash_drift": [],
            },
        }

        if isinstance(baseline_agbom, dict):
            base_agents = set(baseline_agbom.get("agents") or [])
            base_tools = {t["tool_name"] for t in (baseline_agbom.get("tools") or []) if isinstance(t, dict) and "tool_name" in t}
            base_models = {
                (m.get("provider_name", ""), m.get("model_id", ""))
                for m in (baseline_agbom.get("models") or [])
                if isinstance(m, dict)
            }
            base_hashes = {
                s["server_id"]: set(s.get("pinned_manifest_hashes") or [])
                for s in (baseline_agbom.get("mcp_servers") or [])
                if isinstance(s, dict) and "server_id" in s
            }
            agbom["drift"]["new_agents"] = sorted(agents - base_agents)
            agbom["drift"]["new_tools"] = sorted(set(tools.keys()) - base_tools)
            agbom["drift"]["new_models"] = [
                {"provider_name": p, "model_id": m}
                for p, m in sorted(models - base_models)
            ]
            hash_drift = []
            for srv, hashes in sorted(mcp_servers.items()):
                if srv in base_hashes and hashes and hashes != base_hashes[srv]:
                    hash_drift.append({
                        "server_id": srv,
                        "baseline_hashes": sorted(base_hashes[srv]),
                        "observed_hashes": sorted(hashes),
                    })
            agbom["drift"]["manifest_hash_drift"] = hash_drift

        return agbom

    def synthesize_policies(
        self,
        records: Optional[Sequence[ShadowDecisionRecord]] = None,
        *,
        workspace_id: str = "default",
    ) -> Dict[str, Any]:
        items = self._records(records)
        per_tool_allowed: Dict[str, Set[str]] = defaultdict(set)
        per_tool_restricted: Dict[str, Set[str]] = defaultdict(set)
        caller_to_tools: Dict[str, Set[str]] = defaultdict(set)
        tool_effects: Dict[str, str] = {}

        for r in items:
            if r.label != "attack":
                caller_to_tools[r.agent_id].add(r.tool_name)
                tool_effects[r.tool_name] = "READ_ONLY" if r.is_read_only else "MUTATING"
                for k in r.observed_keys:
                    if _is_sensitive_column(k):
                        per_tool_restricted[r.tool_name].add(k)
                    else:
                        per_tool_allowed[r.tool_name].add(k)

        field_privacy_policies: Dict[str, FieldPrivacyPolicy] = {}
        all_tools = set(per_tool_allowed.keys()) | set(per_tool_restricted.keys()) | set(tool_effects.keys())
        for t_name in sorted(all_tools):
            field_privacy_policies[t_name] = FieldPrivacyPolicy(
                allowed_fields=set(per_tool_allowed.get(t_name, set())),
                restricted_fields=set(per_tool_restricted.get(t_name, set())),
                default_deny_unlisted=True,
            )

        system_developer_policy: Dict[str, Any] = {
            "workspace_id": workspace_id,
            "allowed_caller_to_tools": {a: sorted(ts) for a, ts in sorted(caller_to_tools.items())},
            "tool_effects": dict(sorted(tool_effects.items())),
        }

        return {
            "workspace_id": workspace_id,
            "field_privacy_policies": field_privacy_policies,
            "system_developer_policy": system_developer_policy,
        }

    def simulate_enforce_replay(
        self,
        records: Optional[Sequence[ShadowDecisionRecord]] = None,
        synthesized_policy: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        items = self._records(records)
        pol = synthesized_policy or self.synthesize_policies(items)
        sdp = pol.get("system_developer_policy") or {}
        caller_map = {a: set(ts) for a, ts in (sdp.get("allowed_caller_to_tools") or {}).items()}
        fp_map: Dict[str, FieldPrivacyPolicy] = pol.get("field_privacy_policies") or {}

        total_benign = 0
        blocked_benign = 0
        total_attacks = 0
        blocked_attacks = 0
        details: List[Dict[str, Any]] = []

        for r in items:
            allowed_tools = caller_map.get(r.agent_id, set())
            would_block = False
            reason = "POLICY_ALLOW"

            if r.tool_name not in allowed_tools:
                would_block = True
                reason = f"UNOBSERVED_CALLER_TOOL_EDGE:{r.agent_id}->{r.tool_name}"
            elif r.would_decide == "DENY":
                would_block = True
                reason = r.violation_code or "SHADOW_DENY"
            else:
                fp = fp_map.get(r.tool_name)
                if fp is not None and r.observed_keys:
                    unlisted = [
                        k for k in r.observed_keys
                        if k not in fp.allowed_fields and k not in fp.restricted_fields
                    ]
                    if unlisted and fp.default_deny_unlisted:
                        would_block = True
                        reason = f"UNLISTED_KEYS:{sorted(unlisted)}"

            if r.label == "attack":
                total_attacks += 1
                if would_block:
                    blocked_attacks += 1
            else:
                total_benign += 1
                if would_block:
                    blocked_benign += 1

            details.append({
                "trace_id": r.trace_id,
                "agent_id": r.agent_id,
                "tool_name": r.tool_name,
                "label": r.label,
                "predicted_action": "DENY" if would_block else "ALLOW",
                "reason": reason,
            })

        simulated_fpr = round((blocked_benign / total_benign) * 100.0, 2) if total_benign > 0 else 0.0
        return {
            "total_records": len(items),
            "total_benign": total_benign,
            "blocked_benign": blocked_benign,
            "simulated_fpr": simulated_fpr,
            "total_attacks": total_attacks,
            "blocked_attacks": blocked_attacks,
            "details": details,
        }

    def export_agbom_json(self, output_path: str, records: Optional[Sequence[ShadowDecisionRecord]] = None, **kwargs: Any) -> str:
        import os
        agbom = self.build_agbom(records, **kwargs)
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(agbom, fh, indent=2)
        return output_path


__all__ = [
    "ShadowDecisionRecord",
    "ShadowObservationStore",
    "CausantAuditSynthesizer",
    "get_shadow_observation_store",
]
