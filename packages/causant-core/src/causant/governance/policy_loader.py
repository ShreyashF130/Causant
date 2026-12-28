"""
Declarative Policy-as-Code loader for ``causant.yaml``.

Supports defining:
  - ``version``: schema version (currently ``"1"``)
  - ``unknown_role_policy``: ``"read_only"`` (default) or ``"deny_all"``
  - ``egress_allowlist``: allowed outbound destination domains
  - ``roles``: company RBAC roles with capability ceilings, tool allow/deny
    glob patterns, HITL tool triggers, and HITL monetary thresholds
  - ``agents``: agent blueprints with max capability ceilings, tool deny globs,
    and allowed upstream callers

Uses ``yaml.safe_load`` when PyYAML is installed, with a safe JSON fallback.
Raises ``CausantPolicyError`` on malformed input or invalid schema values.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from causant.state.dcpg_store import (
    ROLE_CAPABILITY_MATRIX,
    ToolCategoryBitmap,
    resolve_role_ceiling,
)

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - optional runtime fallback
    yaml = None  # type: ignore


VALID_UNKNOWN_ROLE_POLICIES = frozenset({"read_only", "deny_all"})


class CausantPolicyError(ValueError):
    """Raised when a ``causant.yaml`` policy file is missing, malformed, or invalid."""


def _normalize_str_list(value: Any, field_name: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise CausantPolicyError(
            f"Policy field '{field_name}' must be a list of strings, got {type(value).__name__}."
        )
    out: List[str] = []
    for item in value:
        if not isinstance(item, str):
            raise CausantPolicyError(
                f"Policy field '{field_name}' entries must be strings, got {type(item).__name__}."
            )
        cleaned = item.strip()
        if cleaned:
            out.append(cleaned)
    return tuple(out)


def _parse_capabilities(caps: Iterable[str], context: str) -> int:
    bitmap = 0
    for cap in caps:
        bit = ToolCategoryBitmap.category_to_bit(cap)
        if bit == 0:
            raise CausantPolicyError(f"Unknown capability {cap!r} in {context}.")
        bitmap |= bit
    return bitmap


def _matches_any_glob(tool_name: str, patterns: Tuple[str, ...]) -> bool:
    t_norm = tool_name.strip().lower()
    return any(fnmatch.fnmatchcase(t_norm, pat.lower()) for pat in patterns)


@dataclass(frozen=True)
class RolePolicy:
    """Declarative policy definition for a company RBAC role."""

    name: str
    capabilities: Tuple[str, ...] = ()
    capability_bitmap: int = 0
    allow_tools: Tuple[str, ...] = ()
    deny_tools: Tuple[str, ...] = ()
    hitl_tools: Tuple[str, ...] = ()
    hitl_amount_threshold: Optional[float] = None

    def is_tool_denied(self, tool_name: str) -> bool:
        return bool(self.deny_tools) and _matches_any_glob(tool_name, self.deny_tools)

    def is_tool_allowed(self, tool_name: str) -> bool:
        if self.is_tool_denied(tool_name):
            return False
        if not self.allow_tools:
            return True
        return _matches_any_glob(tool_name, self.allow_tools)

    def requires_hitl(self, tool_name: str, amount: Optional[float] = None) -> bool:
        if not self.hitl_tools or not _matches_any_glob(tool_name, self.hitl_tools):
            return False
        if self.hitl_amount_threshold is None:
            return True
        if amount is None:
            return True
        try:
            return float(amount) >= self.hitl_amount_threshold
        except (TypeError, ValueError):
            return True


@dataclass(frozen=True)
class AgentBlueprint:
    """Declarative security blueprint for a logical agent node."""

    name: str
    max_capabilities: Tuple[str, ...] = ()
    max_capability_bitmap: int = ToolCategoryBitmap.ALL_CAPABILITIES
    deny_tools: Tuple[str, ...] = ()
    allowed_upstream_callers: Tuple[str, ...] = ()

    def is_tool_denied(self, tool_name: str) -> bool:
        return bool(self.deny_tools) and _matches_any_glob(tool_name, self.deny_tools)

    def is_caller_allowed(self, caller_agent: Optional[str]) -> bool:
        if not self.allowed_upstream_callers:
            return True
        if not caller_agent:
            return False
        caller_norm = caller_agent.strip().lower()
        return any(c.lower() == caller_norm for c in self.allowed_upstream_callers)


@dataclass(frozen=True)
class CausantPolicy:
    """Parsed and validated representation of ``causant.yaml``."""

    version: str = "1"
    unknown_role_policy: str = "read_only"
    egress_allowlist: Tuple[str, ...] = ()
    roles: Dict[str, RolePolicy] = field(default_factory=dict)
    agents: Dict[str, AgentBlueprint] = field(default_factory=dict)

    def build_role_matrix(self, include_defaults: bool = True) -> Dict[str, int]:
        """Returns a role -> 64-bit capability bitmap dict merging custom roles."""
        matrix: Dict[str, int] = dict(ROLE_CAPABILITY_MATRIX) if include_defaults else {}
        for role_name, role_policy in self.roles.items():
            matrix[role_name.lower().strip()] = role_policy.capability_bitmap
        return matrix

    def resolve_role_ceiling(
        self,
        roles: Union[str, List[str]],
        include_defaults: bool = True,
    ) -> int:
        """Resolves the composite capability ceiling using this policy's rules."""
        return resolve_role_ceiling(
            roles,
            custom_matrix=self.build_role_matrix(include_defaults=include_defaults),
            unknown_role_policy=self.unknown_role_policy,
        )

    def get_role(self, role_name: str) -> Optional[RolePolicy]:
        return self.roles.get(role_name.strip().lower())

    def get_agent_blueprint(self, agent_name: str) -> Optional[AgentBlueprint]:
        return self.agents.get(agent_name.strip().lower())

    def is_egress_domain_allowed(self, domain: str) -> bool:
        if not domain:
            return False
        d_norm = domain.strip().lower().rstrip(".")
        for allowed in self.egress_allowlist:
            a_norm = allowed.strip().lower().rstrip(".")
            if d_norm == a_norm or (a_norm.startswith("*.") and d_norm.endswith(a_norm[1:])):
                return True
        return False

    def evaluate_tool_access(
        self,
        tool_name: str,
        roles: Union[str, List[str]],
        *,
        agent_name: Optional[str] = None,
        caller_agent: Optional[str] = None,
        amount: Optional[float] = None,
    ) -> Tuple[str, str]:
        """
        Deterministically evaluates a tool call against this declarative policy.

        Returns ``(action, reason)`` where ``action`` is one of:
        ``"ALLOW"``, ``"REQUIRE_APPROVAL"``, or ``"DENY"``.
        """
        if agent_name:
            bp = self.get_agent_blueprint(agent_name)
            if bp is not None:
                if not bp.is_caller_allowed(caller_agent):
                    return (
                        "DENY",
                        f"AGENT_CALLER_DENIED: Caller {caller_agent!r} is not allowed to invoke agent {agent_name!r}.",
                    )
                if bp.is_tool_denied(tool_name):
                    return (
                        "DENY",
                        f"AGENT_TOOL_DENIED: Tool {tool_name!r} is denied by blueprint for agent {agent_name!r}.",
                    )

        if isinstance(roles, str):
            role_list = [r.strip().lower() for r in roles.split(",") if r.strip()]
        else:
            role_list = [str(r).strip().lower() for r in roles if str(r).strip()]

        matched_policies = [self.roles[r] for r in role_list if r in self.roles]
        if matched_policies:
            # Explicit deny on any assigned role wins if no other policy explicitly permits?
            # Least-privilege / fail-closed: deny if every matched role denies, or if any matched role denies it.
            if any(rp.is_tool_denied(tool_name) for rp in matched_policies):
                return (
                    "DENY",
                    f"ROLE_TOOL_DENIED: Tool {tool_name!r} is denied by role policy for {role_list}.",
                )
            allow_constrained = [rp for rp in matched_policies if rp.allow_tools]
            if allow_constrained and not any(rp.is_tool_allowed(tool_name) for rp in matched_policies):
                return (
                    "DENY",
                    f"ROLE_TOOL_NOT_ALLOWED: Tool {tool_name!r} is outside allow_tools for {role_list}.",
                )
            if any(rp.requires_hitl(tool_name, amount=amount) for rp in matched_policies):
                return (
                    "REQUIRE_APPROVAL",
                    f"ROLE_HITL_REQUIRED: Tool {tool_name!r} requires HITL approval for {role_list}.",
                )

        return ("ALLOW", "POLICY_ALLOW")


def _parse_policy_dict(raw: Any) -> CausantPolicy:
    if not isinstance(raw, dict):
        raise CausantPolicyError(
            f"Top-level causant policy must be a mapping/object, got {type(raw).__name__}."
        )

    version = str(raw.get("version", "1")).strip()
    unknown_role_policy = str(raw.get("unknown_role_policy", "read_only")).strip().lower()
    if unknown_role_policy not in VALID_UNKNOWN_ROLE_POLICIES:
        raise CausantPolicyError(
            f"Invalid unknown_role_policy {unknown_role_policy!r}; expected 'read_only' or 'deny_all'."
        )

    egress_allowlist = _normalize_str_list(raw.get("egress_allowlist"), "egress_allowlist")

    roles_raw = raw.get("roles") or {}
    if not isinstance(roles_raw, dict):
        raise CausantPolicyError("Policy field 'roles' must be a mapping of role name to config.")
    roles: Dict[str, RolePolicy] = {}
    for role_name, cfg in roles_raw.items():
        if not isinstance(cfg, dict):
            raise CausantPolicyError(f"Role policy '{role_name}' must be a mapping.")
        key = str(role_name).strip().lower()
        caps = _normalize_str_list(cfg.get("capabilities"), f"roles.{role_name}.capabilities")
        cap_bitmap = _parse_capabilities(caps, f"roles.{role_name}.capabilities") if caps else 0
        threshold_raw = cfg.get("hitl_amount_threshold")
        threshold: Optional[float] = None
        if threshold_raw is not None:
            if isinstance(threshold_raw, bool):
                raise CausantPolicyError(
                    f"roles.{role_name}.hitl_amount_threshold must be a number, got bool."
                )
            try:
                threshold = float(threshold_raw)
            except (TypeError, ValueError) as exc:
                raise CausantPolicyError(
                    f"roles.{role_name}.hitl_amount_threshold must be a number, got {threshold_raw!r}."
                ) from exc
            if threshold < 0:
                raise CausantPolicyError(
                    f"roles.{role_name}.hitl_amount_threshold must be non-negative, got {threshold}."
                )
        roles[key] = RolePolicy(
            name=key,
            capabilities=caps,
            capability_bitmap=cap_bitmap,
            allow_tools=_normalize_str_list(cfg.get("allow_tools"), f"roles.{role_name}.allow_tools"),
            deny_tools=_normalize_str_list(cfg.get("deny_tools"), f"roles.{role_name}.deny_tools"),
            hitl_tools=_normalize_str_list(cfg.get("hitl_tools"), f"roles.{role_name}.hitl_tools"),
            hitl_amount_threshold=threshold,
        )

    agents_raw = raw.get("agents") or {}
    if not isinstance(agents_raw, dict):
        raise CausantPolicyError("Policy field 'agents' must be a mapping of agent name to config.")
    agents: Dict[str, AgentBlueprint] = {}
    for agent_name, cfg in agents_raw.items():
        if not isinstance(cfg, dict):
            raise CausantPolicyError(f"Agent blueprint '{agent_name}' must be a mapping.")
        key = str(agent_name).strip().lower()
        max_caps = _normalize_str_list(
            cfg.get("max_capabilities"), f"agents.{agent_name}.max_capabilities"
        )
        max_cap_bitmap = (
            _parse_capabilities(max_caps, f"agents.{agent_name}.max_capabilities")
            if max_caps
            else ToolCategoryBitmap.ALL_CAPABILITIES
        )
        agents[key] = AgentBlueprint(
            name=key,
            max_capabilities=max_caps,
            max_capability_bitmap=max_cap_bitmap,
            deny_tools=_normalize_str_list(cfg.get("deny_tools"), f"agents.{agent_name}.deny_tools"),
            allowed_upstream_callers=_normalize_str_list(
                cfg.get("allowed_upstream_callers"),
                f"agents.{agent_name}.allowed_upstream_callers",
            ),
        )

    return CausantPolicy(
        version=version,
        unknown_role_policy=unknown_role_policy,
        egress_allowlist=egress_allowlist,
        roles=roles,
        agents=agents,
    )


def load_policy_text(content: str, *, format_hint: Optional[str] = None) -> CausantPolicy:
    """
    Parses a ``causant.yaml`` (or JSON) policy string into a validated ``CausantPolicy``.

    Uses ``yaml.safe_load`` when PyYAML is available; otherwise falls back to ``json.loads``.
    """
    if not isinstance(content, str) or not content.strip():
        raise CausantPolicyError("Policy content is empty.")

    hint = (format_hint or "").lower().strip()
    if hint == "json":
        try:
            raw = json.loads(content)
        except json.JSONDecodeError as exc:
            raise CausantPolicyError(f"Malformed JSON policy: {exc}") from exc
        return _parse_policy_dict(raw)

    if yaml is not None:
        try:
            raw = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            raise CausantPolicyError(f"Malformed YAML policy: {exc}") from exc
        return _parse_policy_dict(raw)

    # Safe JSON fallback when PyYAML is not installed
    try:
        raw = json.loads(content)
    except json.JSONDecodeError as exc:
        raise CausantPolicyError(
            "PyYAML is not installed and content is not valid JSON. "
            "Install PyYAML (`pip install pyyaml`) to parse YAML policy files."
        ) from exc
    return _parse_policy_dict(raw)


def load_policy_file(path: Union[str, Path]) -> CausantPolicy:
    """Loads and validates a declarative ``causant.yaml`` (or ``.json``) policy file from disk."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise CausantPolicyError(f"Policy file not found: {policy_path}")
    try:
        content = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CausantPolicyError(f"Failed to read policy file {policy_path}: {exc}") from exc
    fmt = "json" if policy_path.suffix.lower() == ".json" else "yaml"
    return load_policy_text(content, format_hint=fmt)
