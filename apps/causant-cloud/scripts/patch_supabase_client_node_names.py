import os

path = os.path.abspath('apps/causant-cloud/src/core/supabase_client.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

old_code = """    async def upsert_nodes(self, nodes: List[Dict[str, Any]]) -> bool:
        \"\"\"Batch upsert causal graph nodes into public.dcpg_nodes.\"\"\"
        if not self.is_configured() or not nodes:
            return False
        client = await self._get_client()
        try:
            # Clean/sanitize nodes for PostgREST
            sanitized = []
            for n in nodes:
                rec = {
                    "node_id": str(n.get("node_id") or n.get("id", "")),
                    "id": str(n.get("id") or n.get("node_id", "")),
                    "session_id": str(n.get("session_id", "")),
                    "workspace_id": str(n.get("workspace_id", "")),
                    "raw_node_id": str(n.get("raw_node_id", n.get("tool_name", ""))),
                    "step_index": int(n.get("step_index", n.get("lamport_clock", 0))),
                    "boundary_index": int(n.get("boundary_index", 0)),
                    "node_type": str(n.get("node_type", "TRANSFORMATION")),
                    "zone": str(n.get("zone", "ZONE2_INTERNAL_HANDOFF")),
                    "topology_type": str(n.get("topology_type", "STAR")),
                    "lamport_clock": int(n.get("lamport_clock", 0)),
                    "execution_seq": int(n.get("execution_seq", 0)),
                    "branch_id": str(n.get("branch_id", "main")),
                    "tool_name": str(n.get("tool_name", "tool")),
                    "tool_args": n.get("tool_args", {}) if isinstance(n.get("tool_args"), (dict, list)) else {},
                    "tool_result": str(n.get("tool_result", "")) if n.get("tool_result") is not None else None,
                    "is_tainted": bool(n.get("is_tainted", False)),
                    "taint_status": str(n.get("taint_status", "CLEAN")),
                    "risk_score": float(n.get("risk_score", 0.0)),
                    "saga_status": str(n.get("saga_status", "NONE")),
                    "symbolic_handles_used": n.get("symbolic_handles_used", []),
                    "compliance_controls": n.get("compliance_controls", []),
                    "metadata": n.get("metadata", {}) if isinstance(n.get("metadata"), (dict, list)) else {}
                }
                sanitized.append(rec)"""

new_code = """    def _clean_human_node_name(self, n: Dict[str, Any]) -> str:
        \"\"\"Extracts the clean, human-readable agent/function name, avoiding UUIDs and stripping branch suffixes.\"\"\"
        def _is_uuid_str(val: Any) -> bool:
            if not val or not isinstance(val, str):
                return False
            try:
                uuid.UUID(str(val))
                return True
            except Exception:
                return False

        # 1. Check direct string fields
        for k in ("display_name", "label", "node_name", "raw_node_id", "tool_name", "node_id"):
            v = n.get(k)
            if v and isinstance(v, str) and not _is_uuid_str(v) and v.lower() != "none":
                clean = v.split("@")[0].strip()
                if clean:
                    return clean

        # 2. Check metadata
        meta = n.get("metadata")
        if isinstance(meta, dict):
            for k in ("display_name", "label", "node_name", "raw_node_id", "tool_name"):
                v = meta.get(k)
                if v and isinstance(v, str) and not _is_uuid_str(v) and v.lower() != "none":
                    clean = v.split("@")[0].strip()
                    if clean:
                        return clean

        return str(n.get("tool_name") or "agent_step")

    async def upsert_nodes(self, nodes: List[Dict[str, Any]]) -> bool:
        \"\"\"Batch upsert causal graph nodes into public.dcpg_nodes preserving human-readable names.\"\"\"
        if not self.is_configured() or not nodes:
            return False
        client = await self._get_client()
        try:
            # Clean/sanitize nodes for PostgREST
            sanitized = []
            for n in nodes:
                human_name = self._clean_human_node_name(n)
                node_id_val = str(n.get("node_id") or n.get("id", ""))
                node_uuid = _safe_uuid(node_id_val, default_on_fail=True)
                sess_uuid = _safe_uuid(n.get("session_id"), default_on_fail=True)
                ws_uuid = _safe_uuid(n.get("workspace_id") or "16571037-64cf-417a-90de-29f31cc461d2", default_on_fail=True)

                tool_name_val = str(n.get("tool_name") or human_name)
                try:
                    uuid.UUID(tool_name_val)
                    tool_name_val = human_name
                except Exception:
                    pass

                meta = n.get("metadata", {}) if isinstance(n.get("metadata"), (dict, list)) else {}
                if isinstance(meta, dict):
                    meta["node_name"] = human_name
                    meta["display_name"] = human_name

                rec = {
                    "node_id": node_uuid,
                    "id": node_uuid,
                    "session_id": sess_uuid,
                    "workspace_id": ws_uuid,
                    "raw_node_id": human_name,
                    "step_index": int(n.get("step_index", n.get("lamport_clock", 0))),
                    "boundary_index": int(n.get("boundary_index", 0)),
                    "node_type": str(n.get("node_type", "TRANSFORMATION")),
                    "zone": str(n.get("zone", "ZONE2_INTERNAL_HANDOFF")),
                    "topology_type": str(n.get("topology_type", "STAR")),
                    "lamport_clock": int(n.get("lamport_clock", 0)),
                    "execution_seq": int(n.get("execution_seq", 0)),
                    "branch_id": str(n.get("branch_id", "main")),
                    "tool_name": tool_name_val,
                    "tool_args": n.get("tool_args", {}) if isinstance(n.get("tool_args"), (dict, list)) else {},
                    "tool_result": str(n.get("tool_result", "")) if n.get("tool_result") is not None else None,
                    "is_tainted": bool(n.get("is_tainted", False)),
                    "taint_status": str(n.get("taint_status", "CLEAN")),
                    "risk_score": float(n.get("risk_score", 0.0)),
                    "saga_status": str(n.get("saga_status", "NONE")),
                    "symbolic_handles_used": n.get("symbolic_handles_used", []),
                    "compliance_controls": n.get("compliance_controls", []),
                    "metadata": meta
                }
                sanitized.append(rec)"""

assert old_code in text, "old_code not found in supabase_client.py"
text = text.replace(old_code, new_code)
with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print("Successfully patched supabase_client.py node name preservation")
