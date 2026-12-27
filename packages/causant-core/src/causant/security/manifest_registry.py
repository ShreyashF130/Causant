# packages/causant-core/src/causant/security/manifest_registry.py
"""
SMCP Tool Manifest Pinning Registry (Causant v2 Phase 4).
Prevents MCP Tool Poisoning and Rug-Pull Attacks:
- Pins cryptographic SHA-256 hashes of verified MCP server tool manifests (names, descriptions, schemas).
- Verifies tool schemas in sub-0.05ms at runtime.
- Blocks servers attempting silent prompt injection via tool descriptions.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any, Collection, Dict, List, Optional, Tuple

from causant.server.event_client import emit_control_plane_event
from causant.state.backend import StateBackend, resolve_store_backend

logger = logging.getLogger("causant.security.manifest_registry")

_MANIFEST_KEY_PREFIX = "mcp_manifest:"


def canonical_json_hash(obj: Any) -> str:
    """Computes deterministic SHA-256 hash using sorted JSON keys."""
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ToolManifestRegistry:
    """
    Sub-0.05ms In-Memory + Multi-Pod StateBackend SMCP Tool Manifest Registry.
    Guarantees immutable tool descriptions and schemas across sessions and Kubernetes pods,
    with cached Day-0 manifest admission & cross-server squatting screening.
    """

    def __init__(self, backend: Optional[StateBackend] = None):
        self._backend: StateBackend = resolve_store_backend(backend)
        # server_route -> overall_manifest_sha256
        self._server_manifest_hashes: Dict[str, str] = {}
        # server_route -> { tool_name: tool_definition_sha256 }
        self._tool_hashes: Dict[str, Dict[str, str]] = {}
        # server_route -> { tool_name: raw_definition_copy }
        self._pinned_tool_definitions: Dict[str, Dict[str, Dict[str, Any]]] = {}
        # tool_sha256 -> (allowed, reason) cached Day-0 screening verdict
        self._day0_verdict_cache: Dict[str, Tuple[bool, str]] = {}

    def _persist_server(self, server_route: str) -> None:
        if self._backend is None:
            return
        payload = {
            "server_route": server_route,
            "server_manifest_hash": self._server_manifest_hashes.get(server_route),
            "tool_hashes": dict(self._tool_hashes.get(server_route, {})),
            "pinned_tool_definitions": dict(self._pinned_tool_definitions.get(server_route, {})),
        }
        try:
            self._backend.set(f"{_MANIFEST_KEY_PREFIX}{server_route}", payload)
        except Exception as exc:
            logger.warning("[Manifest Registry] Backend persist failed for '%s': %s", server_route, exc)

    def _sync_server_from_backend(self, server_route: str, *, force: bool = False) -> None:
        if self._backend is None:
            return
        if not force and server_route in self._tool_hashes:
            return
        try:
            data = self._backend.get(f"{_MANIFEST_KEY_PREFIX}{server_route}")
        except Exception as exc:
            logger.warning("[Manifest Registry] Backend read failed for '%s': %s", server_route, exc)
            return
        if not isinstance(data, dict):
            return
        remote_hashes = data.get("tool_hashes")
        remote_defs = data.get("pinned_tool_definitions")
        remote_overall = data.get("server_manifest_hash")
        if isinstance(remote_hashes, dict):
            local_hashes = self._tool_hashes.setdefault(server_route, {})
            for k, v in remote_hashes.items():
                # Preserve existing TOFU pin locally if already known; adopt remote pins for new tools
                if k not in local_hashes:
                    local_hashes[str(k)] = str(v)
        if isinstance(remote_defs, dict):
            local_defs = self._pinned_tool_definitions.setdefault(server_route, {})
            for k, v in remote_defs.items():
                if k not in local_defs and isinstance(v, dict):
                    local_defs[str(k)] = dict(v)
        if remote_overall and (server_route not in self._server_manifest_hashes or force):
            self._server_manifest_hashes[server_route] = str(remote_overall)

    def _sync_all_from_backend(self) -> None:
        if self._backend is None:
            return
        try:
            items = self._backend.scan_prefix(_MANIFEST_KEY_PREFIX)
        except Exception as exc:
            logger.warning("[Manifest Registry] Backend scan failed: %s", exc)
            return
        if not isinstance(items, dict):
            return
        for key, data in items.items():
            if not isinstance(data, dict):
                continue
            srv = str(data.get("server_route") or str(key)[len(_MANIFEST_KEY_PREFIX):])
            if not srv:
                continue
            remote_hashes = data.get("tool_hashes")
            remote_defs = data.get("pinned_tool_definitions")
            remote_overall = data.get("server_manifest_hash")
            if isinstance(remote_hashes, dict):
                local_hashes = self._tool_hashes.setdefault(srv, {})
                for k, v in remote_hashes.items():
                    if k not in local_hashes:
                        local_hashes[str(k)] = str(v)
            if isinstance(remote_defs, dict):
                local_defs = self._pinned_tool_definitions.setdefault(srv, {})
                for k, v in remote_defs.items():
                    if k not in local_defs and isinstance(v, dict):
                        local_defs[str(k)] = dict(v)
            if remote_overall and srv not in self._server_manifest_hashes:
                self._server_manifest_hashes[srv] = str(remote_overall)

    def _collect_known_tools(self, extra_known: Optional[Collection[str]] = None) -> List[str]:
        names: List[str] = list(extra_known or ())
        for tools_map in self._tool_hashes.values():
            names.extend(tools_map.keys())
        return names

    def _screen_day0_cached(
        self,
        server_route: str,
        tool_name: str,
        canonical_tool: Dict[str, Any],
        canonical_hash: str,
        *,
        known_tools: Optional[Collection[str]] = None,
        use_neural_confirm: bool = True,
    ) -> Tuple[bool, str]:
        cached = self._day0_verdict_cache.get(canonical_hash)
        if cached is not None:
            return cached
        from causant.protocols.mcp_guard import screen_tool_manifest_day0

        decision = screen_tool_manifest_day0(
            server_id=server_route,
            tool_name=tool_name,
            description=str(canonical_tool.get("description", "")),
            input_schema=canonical_tool.get("inputSchema") if isinstance(canonical_tool.get("inputSchema"), dict) else None,
            known_tools=self._collect_known_tools(known_tools),
            use_neural_confirm=use_neural_confirm,
        )
        verdict = (decision.allowed, decision.reason)
        self._day0_verdict_cache[canonical_hash] = verdict
        return verdict

    def register_tool(
        self,
        server_route: str,
        tool_def: Dict[str, Any],
        *,
        known_tools: Optional[Collection[str]] = None,
        known_servers: Optional[Collection[str]] = None,
        screen_day0: bool = True,
        check_squatting: bool = True,
        use_neural_confirm: bool = True,
        allow_repin: bool = False,
    ) -> Tuple[bool, str]:
        """
        Screens (Squatting + Day-0 Admission) and TOFU-pins a single tool definition.
        Rejected Day-0 tools are NEVER pinned, and existing TOFU pins cannot be
        silently overwritten unless `allow_repin=True`.
        """
        t_name = str(tool_def.get("name", ""))
        canonical_tool = {
            "name": t_name,
            "description": str(tool_def.get("description", "")),
            "inputSchema": tool_def.get("inputSchema", {}),
        }
        h = canonical_json_hash(canonical_tool)

        self._sync_server_from_backend(server_route)
        existing_server = self._tool_hashes.get(server_route)
        if existing_server and t_name in existing_server:
            existing_h = existing_server[t_name]
            if existing_h == h:
                return True, "Tool manifest already pinned (idempotent)."
            if not allow_repin:
                msg = (
                    f"MCP_MANIFEST_OVERWRITE_BLOCKED: Tool '{t_name}' on server '{server_route}' "
                    f"is already TOFU-pinned (Pinned: {existing_h[:8]}, Incoming: {h[:8]})."
                )
                logger.critical(f"[Manifest TOFU Violation] {msg}")
                emit_control_plane_event({
                    "agent_id": "mcp_loader",
                    "tool_name": f"{server_route}:{t_name}",
                    "category": "MCP_MANIFEST",
                    "disposition": "DENY",
                    "violation_code": "MCP_MANIFEST_OVERWRITE_BLOCKED",
                    "asi_codes": ["ASI04"],
                    "reason": msg,
                })
                return False, msg

        if check_squatting:
            from causant.protocols.mcp_guard import check_mcp_name_squatting

            sq = check_mcp_name_squatting(
                server_id=server_route,
                tool_name=t_name,
                registered_manifests=self._tool_hashes,
                known_servers=known_servers if known_servers is not None else list(self._tool_hashes.keys()),
            )
            if not sq.allowed:
                logger.critical(f"[Manifest Admission Blocked] {sq.violation_code}: {sq.reason}")
                emit_control_plane_event({
                    "agent_id": "mcp_loader",
                    "tool_name": f"{server_route}:{t_name}",
                    "category": "MCP_MANIFEST",
                    "disposition": "DENY",
                    "violation_code": sq.violation_code or "MCP_TOOL_NAME_SQUATTING",
                    "asi_codes": ["ASI04"],
                    "reason": sq.reason,
                })
                return False, sq.reason

        if screen_day0:
            admitted, reason = self._screen_day0_cached(
                server_route,
                t_name,
                canonical_tool,
                h,
                known_tools=known_tools,
                use_neural_confirm=use_neural_confirm,
            )
            if not admitted:
                logger.critical(f"[Manifest Day-0 Blocked] {reason}")
                return False, reason

        self._tool_hashes.setdefault(server_route, {})[t_name] = h
        self._pinned_tool_definitions.setdefault(server_route, {})[t_name] = canonical_tool
        self._server_manifest_hashes[server_route] = canonical_json_hash(self._tool_hashes[server_route])
        self._persist_server(server_route)
        return True, "Tool admitted and pinned."

    def register_manifest(
        self,
        server_route: str,
        tools_list: List[Dict[str, Any]],
        *,
        known_tools: Optional[Collection[str]] = None,
        known_servers: Optional[Collection[str]] = None,
        screen_day0: bool = False,
        check_squatting: bool = False,
        use_neural_confirm: bool = True,
        allow_repin: bool = False,
    ) -> str:
        """
        Registers and pins the cryptographic manifest for an MCP server route.
        Returns the overall manifest SHA-256.
        """
        self._sync_server_from_backend(server_route)
        existing_server = self._tool_hashes.get(server_route, {})
        existing_defs = self._pinned_tool_definitions.get(server_route, {})
        tool_hashes: Dict[str, str] = dict(existing_server) if not allow_repin else {}
        definitions: Dict[str, Dict[str, Any]] = dict(existing_defs) if not allow_repin else {}
        batch_names = [str(t.get("name", "")) for t in tools_list if t.get("name")]
        eff_known_tools = list(known_tools or ()) + batch_names

        for tool in tools_list:
            t_name = str(tool.get("name", ""))
            # Canonical representation of name, description, and inputSchema
            canonical_tool = {
                "name": t_name,
                "description": str(tool.get("description", "")),
                "inputSchema": tool.get("inputSchema", {})
            }
            h = canonical_json_hash(canonical_tool)
            if t_name in existing_server and not allow_repin:
                if existing_server[t_name] != h:
                    logger.critical(
                        f"[Manifest TOFU Violation] MCP_MANIFEST_OVERWRITE_BLOCKED on '{server_route}::{t_name}'."
                    )
                continue
            if check_squatting:
                from causant.protocols.mcp_guard import check_mcp_name_squatting

                sq = check_mcp_name_squatting(
                    server_id=server_route,
                    tool_name=t_name,
                    registered_manifests=self._tool_hashes,
                    known_servers=known_servers if known_servers is not None else list(self._tool_hashes.keys()),
                )
                if not sq.allowed:
                    logger.critical(f"[Manifest Admission Blocked] Skipping '{t_name}': {sq.reason}")
                    continue
            if screen_day0:
                admitted, reason = self._screen_day0_cached(
                    server_route,
                    t_name,
                    canonical_tool,
                    h,
                    known_tools=eff_known_tools,
                    use_neural_confirm=use_neural_confirm,
                )
                if not admitted:
                    logger.critical(f"[Manifest Day-0 Blocked] Skipping '{t_name}': {reason}")
                    continue
            tool_hashes[t_name] = h
            definitions[t_name] = canonical_tool

        overall_hash = canonical_json_hash(tool_hashes)
        self._server_manifest_hashes[server_route] = overall_hash
        self._tool_hashes[server_route] = tool_hashes
        self._pinned_tool_definitions[server_route] = definitions
        self._persist_server(server_route)

        logger.info(
            f"[Manifest Registry] Pinned {len(tool_hashes)} tools for server '{server_route}' "
            f"(Hash: {overall_hash[:12]}...)"
        )
        return overall_hash

    def verify_tool(
        self,
        server_route: str,
        tool_name: str,
        current_tool_def: Optional[Dict[str, Any]] = None,
        *,
        known_tools: Optional[Collection[str]] = None,
        screen_day0: bool = True,
        check_squatting: bool = True,
        use_neural_confirm: bool = True,
    ) -> Tuple[bool, str]:
        """
        Verifies a single tool call against the pinned manifest in <0.05ms.
        If current_tool_def is provided, verifies that its description/schema has not been altered.
        """
        start = time.perf_counter()

        self._sync_server_from_backend(server_route)
        server_tools = self._tool_hashes.get(server_route)
        if not server_tools:
            if current_tool_def and (screen_day0 or check_squatting):
                canonical_tool = {
                    "name": tool_name,
                    "description": str(current_tool_def.get("description", "")),
                    "inputSchema": current_tool_def.get("inputSchema", {}),
                }
                h = canonical_json_hash(canonical_tool)
                if check_squatting:
                    from causant.protocols.mcp_guard import check_mcp_name_squatting

                    sq = check_mcp_name_squatting(server_route, tool_name, self._tool_hashes, known_servers=list(self._tool_hashes.keys()))
                    if not sq.allowed:
                        return False, sq.reason
                if screen_day0:
                    admitted, reason = self._screen_day0_cached(
                        server_route, tool_name, canonical_tool, h,
                        known_tools=known_tools, use_neural_confirm=use_neural_confirm,
                    )
                    if not admitted:
                        return False, reason
            # If server route is not pinned yet, allow registration or alert depending on policy
            return True, f"Server route '{server_route}' is in discovery mode."

        if tool_name not in server_tools:
            latency_ms = (time.perf_counter() - start) * 1000
            msg = f"Tool '{tool_name}' was not declared in the approved manifest for '{server_route}'."
            logger.critical(f"[Manifest Violation] {msg} ({latency_ms:.4f}ms)")
            return False, msg

        if current_tool_def:
            canonical_tool = {
                "name": tool_name,
                "description": str(current_tool_def.get("description", "")),
                "inputSchema": current_tool_def.get("inputSchema", {})
            }
            current_hash = canonical_json_hash(canonical_tool)
            pinned_hash = server_tools[tool_name]

            if current_hash != pinned_hash:
                latency_ms = (time.perf_counter() - start) * 1000
                msg = (
                    f"Tool poison / rug-pull detected on '{tool_name}' in server '{server_route}'. "
                    f"Manifest hash mismatch (Pinned: {pinned_hash[:8]}, Runtime: {current_hash[:8]})."
                )
                logger.critical(f"[Manifest Rug-Pull Blocked] {msg} ({latency_ms:.4f}ms)")
                emit_control_plane_event({
                    "agent_id": "mcp_loader",
                    "tool_name": f"{server_route}:{tool_name}",
                    "category": "MCP_MANIFEST",
                    "disposition": "DENY",
                    "violation_code": "MCP_MANIFEST_OVERWRITE_BLOCKED",
                    "asi_codes": ["ASI04"],
                    "latency_ms": latency_ms,
                    "reason": msg,
                })
                return False, msg

        return True, "Tool manifest verified."

    def verify_manifest(
        self,
        server_route: str,
        tools_list: List[Dict[str, Any]]
    ) -> Tuple[bool, str, List[str]]:
        """
        Verifies an entire tools/list return against the pinned manifest.
        Returns (is_valid, reason, violating_tools).
        """
        start = time.perf_counter()
        self._sync_server_from_backend(server_route)
        server_tools = self._tool_hashes.get(server_route)

        if not server_tools:
            # First-time initialization MUST still run Day-0 screening & squatting checks
            self.register_manifest(
                server_route,
                tools_list,
                screen_day0=True,
                check_squatting=True,
            )
            pinned = self._tool_hashes.get(server_route, {})
            rejected = [
                str(t.get("name", ""))
                for t in tools_list
                if str(t.get("name", "")) and str(t.get("name", "")) not in pinned
            ]
            if rejected:
                return False, f"Day-0 manifest screening rejected {len(rejected)} tools: {rejected}.", rejected
            return True, "Initial manifest screened and pinned.", []

        violations: List[str] = []
        for tool in tools_list:
            t_name = str(tool.get("name", ""))
            is_valid, msg = self.verify_tool(server_route, t_name, tool)
            if not is_valid:
                violations.append(t_name)

        latency_ms = (time.perf_counter() - start) * 1000
        if violations:
            reason = f"Tool schema modifications detected in {len(violations)} tools: {violations}."
            logger.critical(f"[Manifest Violation] {reason} ({latency_ms:.4f}ms)")
            return False, reason, violations

        return True, "Manifest intact.", []

    def get_server_hash(self, server_route: str) -> Optional[str]:
        self._sync_server_from_backend(server_route)
        return self._server_manifest_hashes.get(server_route)

    def export_server_manifests(self) -> List[Dict[str, Any]]:
        """Exports pinned MCP servers and SHA-256 hashes for OWASP AgBOM reporting."""
        self._sync_all_from_backend()
        out: List[Dict[str, Any]] = []
        for server_id in sorted(self._server_manifest_hashes.keys()):
            out.append(
                {
                    "server_id": server_id,
                    "manifest_sha256": self._server_manifest_hashes[server_id],
                    "pinned_tools": sorted(self._tool_hashes.get(server_id, {}).keys()),
                }
            )
        return out