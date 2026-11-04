import os
import sys

path = os.path.abspath('apps/causant-cloud/src/core/supabase_client.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read()

# Replace CRLF with LF for consistency
text = text.replace('\r\n', '\n')

old_imports = """import os
import json
import time
import logging
import datetime
from typing import Dict, Any, List, Optional, Union
import httpx
from src.core.config import get_settings

logger = logging.getLogger("causant.supabase")"""

new_imports = """import os
import json
import time
import uuid
import hashlib
import logging
import datetime
from typing import Dict, Any, List, Optional, Union
import httpx
from src.core.config import get_settings

logger = logging.getLogger("causant.supabase")


def _safe_uuid(val: Any, default_on_fail: bool = True) -> Optional[str]:
    \"\"\"Coerces arbitrary string/UUID values into RFC 4122 compliant UUID strings.\"\"\"
    if not val:
        return str(uuid.uuid4()) if default_on_fail else None
    try:
        return str(uuid.UUID(str(val)))
    except (ValueError, AttributeError, TypeError):
        h = hashlib.md5(str(val).encode('utf-8')).hexdigest()
        return str(uuid.UUID(h))"""

text = text.replace(old_imports, new_imports)

old_upsert_edges = """    async def upsert_edges(self, edges: List[Dict[str, Any]]) -> bool:
        \"\"\"Batch upsert causal graph edges into public.dcpg_edges.\"\"\"
        if not self.is_configured() or not edges:
            return False
        client = await self._get_client()
        try:
            sanitized = []
            for e in edges:
                rec = {
                    "edge_id": str(e.get("edge_id") or e.get("id", "")),
                    "id": str(e.get("id") or e.get("edge_id", "")),
                    "session_id": str(e.get("session_id", "")),
                    "workspace_id": str(e.get("workspace_id", "")),
                    "source_node_id": str(e.get("source_node_id", "")),
                    "target_node_id": str(e.get("target_node_id", "")),
                    "edge_type": str(e.get("edge_type", "CONTROL_FLOW")),
                    "flow_class": str(e.get("flow_class", "CONTEXT_INHERITANCE")),
                    "detection_tier": str(e.get("detection_tier") or "HEURISTIC_OVERRIDE"),
                    "confidence_score": float(e.get("confidence_score", 1.0)),
                    "lamport_clock": int(e.get("lamport_clock", 0)),
                    "metadata": e.get("metadata", {}) if isinstance(e.get("metadata"), (dict, list)) else {}
                }
                sanitized.append(rec)

            resp = await client.post(
                "/rest/v1/dcpg_edges",
                headers={"Prefer": "resolution=merge-duplicates"},
                json=sanitized
            )
            return resp.status_code in (200, 201)
        except Exception as e:
            logger.warning(f"Failed to upsert {len(edges)} edges: {e}")
            return False"""

new_upsert_edges = """    async def upsert_edges(self, edges: List[Dict[str, Any]]) -> bool:
        \"\"\"Batch upsert causal graph edges into public.dcpg_edges.\"\"\"
        if not self.is_configured() or not edges:
            return False
        client = await self._get_client()
        try:
            sanitized = []
            for e in edges:
                edge_id = str(e.get("edge_id") or e.get("id") or "")
                edge_uuid = _safe_uuid(edge_id, default_on_fail=True)

                src_val = e.get("source_node_id") or e.get("source") or ""
                source_uuid = _safe_uuid(src_val, default_on_fail=False)

                tgt_val = e.get("target_node_id") or e.get("target") or ""
                target_uuid = _safe_uuid(tgt_val, default_on_fail=False)

                if not source_uuid or not target_uuid:
                    continue

                sess_uuid = _safe_uuid(e.get("session_id"), default_on_fail=True)
                ws_uuid = _safe_uuid(e.get("workspace_id") or "16571037-64cf-417a-90de-29f31cc461d2", default_on_fail=True)

                rec = {
                    "edge_id": edge_uuid,
                    "id": edge_uuid,
                    "session_id": sess_uuid,
                    "workspace_id": ws_uuid,
                    "source_node_id": source_uuid,
                    "target_node_id": target_uuid,
                    "edge_type": str(e.get("edge_type", "CONTROL_FLOW")),
                    "flow_class": str(e.get("flow_class", "CONTEXT_INHERITANCE")),
                    "detection_tier": str(e.get("detection_tier") or "HEURISTIC_OVERRIDE"),
                    "confidence_score": float(e.get("confidence_score", 1.0)),
                    "lamport_clock": int(e.get("lamport_clock", 0)),
                    "metadata": e.get("metadata", {}) if isinstance(e.get("metadata"), (dict, list)) else {}
                }
                sanitized.append(rec)

            if not sanitized:
                return False

            resp = await client.post(
                "/rest/v1/dcpg_edges",
                headers={"Prefer": "resolution=merge-duplicates"},
                json=sanitized
            )
            return resp.status_code in (200, 201)
        except Exception as e:
            logger.warning(f"Failed to upsert {len(edges)} edges: {e}")
            return False"""

text = text.replace(old_upsert_edges, new_upsert_edges)

old_upsert_hitl = """    async def upsert_hitl_challenge(self, challenge_data: Dict[str, Any]) -> bool:
        \"\"\"Upsert a cryptographic HITL challenge record into public.hitl_challenges.\"\"\"
        if not self.is_configured():
            return False
        client = await self._get_client()
        try:
            resp = await client.post(
                "/rest/v1/hitl_challenges",
                headers={"Prefer": "resolution=merge-duplicates,return=representation"},
                json=challenge_data
            )
            return resp.status_code in (200, 201)
        except Exception as e:
            logger.warning(f"Failed to upsert challenge {challenge_data.get('challenge_id')}: {e}")
            return False"""

new_upsert_hitl = """    async def upsert_hitl_challenge(self, challenge_data: Dict[str, Any]) -> bool:
        \"\"\"Upsert a cryptographic HITL challenge record into public.hitl_challenges.\"\"\"
        if not self.is_configured():
            return False
        client = await self._get_client()
        try:
            raw_ws = challenge_data.get("workspace_id") or (challenge_data.get("metadata") or {}).get("workspace_id") or "16571037-64cf-417a-90de-29f31cc461d2"
            ws_uuid = _safe_uuid(raw_ws, default_on_fail=True)

            created_at = challenge_data.get("created_at")
            if isinstance(created_at, (int, float)):
                created_at = datetime.datetime.fromtimestamp(created_at, tz=datetime.timezone.utc).isoformat()
            elif not created_at:
                created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

            expires_at = challenge_data.get("expires_at")
            if isinstance(expires_at, (int, float)):
                expires_at = datetime.datetime.fromtimestamp(expires_at, tz=datetime.timezone.utc).isoformat()
            elif not expires_at:
                expires_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)).isoformat()

            decided_at = challenge_data.get("decided_at")
            if isinstance(decided_at, (int, float)):
                decided_at = datetime.datetime.fromtimestamp(decided_at, tz=datetime.timezone.utc).isoformat()

            canon_args = challenge_data.get("canonical_args_json")
            if isinstance(canon_args, str):
                try:
                    canon_args = json.loads(canon_args)
                except Exception:
                    canon_args = {"raw": canon_args}
            elif not isinstance(canon_args, (dict, list)):
                canon_args = challenge_data.get("tool_args") or {}

            sanitized = {
                "challenge_id": str(challenge_data.get("challenge_id")),
                "workspace_id": ws_uuid,
                "trace_id": str(challenge_data.get("trace_id", "")),
                "tool_name": str(challenge_data.get("tool_name", "")),
                "canonical_args_json": canon_args,
                "challenge_hash": str(challenge_data.get("challenge_hash", "")),
                "principal_id": str(challenge_data.get("principal_id", "system")),
                "principal_roles": challenge_data.get("principal_roles", []),
                "delegation_chain": challenge_data.get("delegation_chain", []),
                "status": str(challenge_data.get("status", "PENDING")),
                "approver_id": challenge_data.get("approver_id"),
                "decision_reason": challenge_data.get("decision_reason"),
                "saga_rollback_plan": challenge_data.get("saga_rollback_plan", []),
                "expires_at": expires_at,
                "decided_at": decided_at,
                "created_at": created_at
            }

            resp = await client.post(
                "/rest/v1/hitl_challenges",
                headers={"Prefer": "resolution=merge-duplicates,return=representation"},
                json=sanitized
            )
            return resp.status_code in (200, 201)
        except Exception as e:
            logger.warning(f"Failed to upsert challenge {challenge_data.get('challenge_id')}: {e}")
            return False"""

text = text.replace(old_upsert_hitl, new_upsert_hitl)

with open(path, 'w', encoding='utf-8') as f:
    f.write(text)

print("Successfully patched supabase_client.py")
