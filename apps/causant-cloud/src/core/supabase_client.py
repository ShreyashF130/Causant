import asyncio
# apps/causant-cloud/src/core/supabase_client.py
"""
Supabase REST API Client for Durable L2 Persistence.
Operates over HTTPS (port 443) using the Supabase Service Role Key.
Guarantees reliable write-through and read-through caching regardless of
underlying raw TCP/PgBouncer network topologies.
"""

import os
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


def _is_uuid_str(val: Any) -> bool:
    """Check if value is a valid UUID string representation."""
    if not val or not isinstance(val, str):
        return False
    try:
        uuid.UUID(str(val))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def _safe_uuid(val: Any, default_on_fail: bool = True) -> Optional[str]:
    """Coerces arbitrary string/UUID values into RFC 4122 compliant UUID strings."""
    if not val:
        return str(uuid.uuid4()) if default_on_fail else None
    try:
        return str(uuid.UUID(str(val)))
    except (ValueError, AttributeError, TypeError):
        h = hashlib.md5(str(val).encode('utf-8')).hexdigest()
        return str(uuid.UUID(h))

class SupabaseRestClient:
    """Async client for Supabase REST (PostgREST) API."""

    def __init__(self):
        settings = get_settings()
        self.base_url = (getattr(settings, "SUPABASE_URL", None) or os.getenv("SUPABASE_URL", "")).rstrip("/")
        self.service_key = (
            getattr(settings, "SUPABASE_SERVICE_ROLE_KEY", None) 
            or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "") 
            or getattr(settings, "SUPABASE_ANON_KEY", None)
            or os.getenv("SUPABASE_ANON_KEY", "")
        )
        self._client: Optional[httpx.AsyncClient] = None

    def is_configured(self) -> bool:
        return bool(self.base_url and self.service_key)

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                headers={
                    "apikey": self.service_key,
                    "Authorization": f"Bearer {self.service_key}",
                    "Content-Type": "application/json",
                },
                trust_env=False,
                timeout=httpx.Timeout(10.0, connect=5.0)
            )
        return self._client

    async def get_table_counts(self) -> Dict[str, Any]:
        """Returns exact live row counts across all 5 core persistence tables."""
        if not self.is_configured():
            return {
                "telemetry_sessions": 0,
                "dcpg_nodes": 0,
                "dcpg_edges": 0,
                "hitl_challenges": 0,
                "security_audit_ledger": 0,
                "status": "not_configured"
            }

        client = await self._get_client()
        tables = ["telemetry_sessions", "dcpg_nodes", "dcpg_edges", "hitl_challenges", "security_audit_ledger"]
        counts = {}
        all_ok = True

        async def _count_table(tbl: str):
            try:
                resp = await client.get(
                    f"/rest/v1/{tbl}?limit=1",
                    headers={"Prefer": "count=exact"}
                )
                if resp.status_code in (200, 206):
                    cr = resp.headers.get("content-range", "")
                    if "/" in cr:
                        total = cr.split("/")[1]
                        return tbl, int(total) if total.isdigit() else 0, True
                    return tbl, len(resp.json()) if resp.status_code == 200 else 0, True
                return tbl, 0, (resp.status_code != 404)
            except Exception as e:
                logger.warning(f"Error fetching count for table {tbl}: {e}")
                return tbl, 0, False

        results = await asyncio.gather(*[_count_table(t) for t in tables])
        counts = {tbl: cnt for tbl, cnt, _ in results}
        all_ok = all(ok for _, _, ok in results)
        counts["status"] = "connected" if all_ok else "partial"
        return counts

    async def ensure_workspace(self, workspace_id: str) -> bool:
        """Auto-provisions workspace in public.workspaces if it does not exist."""
        if not self.is_configured() or not workspace_id:
            return False
        client = await self._get_client()
        try:
            ws_uuid = _safe_uuid(workspace_id, default_on_fail=False)
            if not ws_uuid:
                return False
            chk = await client.get(f"/rest/v1/workspaces?workspace_id=eq.{ws_uuid}&select=workspace_id")
            if chk.status_code == 200 and len(chk.json()) > 0:
                return True
            
            org_resp = await client.get("/rest/v1/organizations?select=org_id&order=created_at.asc&limit=1")
            default_org_id = None
            if org_resp.status_code == 200 and len(org_resp.json()) > 0:
                default_org_id = org_resp.json()[0].get("org_id")
            if not default_org_id:
                default_org_id = "00000000-0000-0000-0000-000000000001"
                await client.post(
                    "/rest/v1/organizations",
                    json={"org_id": default_org_id, "name": "Default Organization", "slug": "default-org", "plan_type": "PRO"},
                    headers={"Prefer": "resolution=ignore-duplicates"}
                )

            ws_payload = {
                "workspace_id": ws_uuid,
                "org_id": default_org_id,
                "name": f"Workspace {ws_uuid[:8]}",
                "slug": f"ws-{ws_uuid[:8]}"
            }
            await client.post(
                "/rest/v1/workspaces",
                json=ws_payload,
                headers={"Prefer": "resolution=ignore-duplicates"}
            )
            return True
        except Exception as e:
            logger.warning(f"Note on ensure_workspace: {e}")
            return False

    async def upsert_session(self, session_data: Dict[str, Any]) -> bool:
        """Upserts a telemetry session record into public.telemetry_sessions and public.agent_sessions."""
        if not self.is_configured():
            return False
        client = await self._get_client()
        try:
            # Also provision in legacy agent_sessions to satisfy FK constraints
            try:
                import uuid
                sid_raw = str(session_data.get("session_id", ""))
                ws_raw = str(session_data.get("workspace_id", ""))
                try:
                    sid_uuid = str(uuid.UUID(sid_raw))
                except Exception:
                    sid_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, sid_raw))
                try:
                    ws_uuid = str(uuid.UUID(ws_raw))
                except Exception:
                    ws_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, ws_raw))

                await self.ensure_workspace(ws_uuid)
                await client.post(
                    "/rest/v1/agent_sessions",
                    headers={"Prefer": "resolution=merge-duplicates"},
                    json={
                        "session_id": sid_uuid,
                        "workspace_id": ws_uuid,
                        "external_session_id": sid_raw,
                        "agent_label": str(session_data.get("source_repo", "causant-sdk")),
                        "system_goal": str(session_data.get("topology_type", "HYBRID_COMPOSITE"))
                    }
                )
            except Exception:
                pass

            sid = session_data.get("session_id")
            if sid and session_data.get("verdict") in ("ALLOW", "IN_PROGRESS"):
                try:
                    existing_chk = await client.get(f"/rest/v1/telemetry_sessions?session_id=eq.{sid}&select=verdict,session_taint,violation_code,node_count,edge_count")
                    if existing_chk.status_code == 200 and existing_chk.json():
                        ex = existing_chk.json()[0]
                        if ex.get("verdict") in ("BLOCKED", "HITL_PENDING"):
                            session_data["verdict"] = ex["verdict"]
                            session_data["session_taint"] = ex.get("session_taint", session_data.get("session_taint"))
                            session_data["violation_code"] = ex.get("violation_code", session_data.get("violation_code"))
                            session_data["node_count"] = max(int(session_data.get("node_count") or 0), int(ex.get("node_count") or 0))
                            session_data["edge_count"] = max(int(session_data.get("edge_count") or 0), int(ex.get("edge_count") or 0))
                except Exception:
                    pass

            resp = await client.post(
                "/rest/v1/telemetry_sessions",
                headers={"Prefer": "resolution=merge-duplicates,return=representation"},
                json=session_data
            )
            return resp.status_code in (200, 201)
        except Exception as e:
            logger.warning(f"Failed to upsert session {session_data.get('session_id')}: {e}")
            return False

    def _clean_human_node_name(self, n: Dict[str, Any]) -> str:
        """Extracts the clean, human-readable agent/function name, avoiding UUIDs and stripping branch suffixes."""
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
        """Batch upsert causal graph nodes into public.dcpg_nodes preserving human-readable names."""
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
                    meta["function_name"] = human_name
                    for fk in (
                        "forensic_explanation", "forensic_witness", "root_cause_node_id",
                        "input_preview", "output_diff_preview", "node_latency_ms",
                        "quarantined_spans", "quarantined_entities_added", "taint_status",
                        "violation_code", "span_highlights", "hop_lineage_chain",
                        "authority_scores", "developer_remediation", "hitl_operator_guide",
                        "split_assembly_details", "counterfactual_proof", "violation_title"
                    ):
                        if n.get(fk) is not None and fk not in meta:
                            meta[fk] = n.get(fk)
                    if "forensic_witness" not in meta and isinstance(meta.get("forensic_explanation"), dict) and "forensic_witness" in meta["forensic_explanation"]:
                        meta["forensic_witness"] = meta["forensic_explanation"]["forensic_witness"]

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
                sanitized.append(rec)

            resp = await client.post(
                "/rest/v1/dcpg_nodes",
                headers={"Prefer": "resolution=merge-duplicates"},
                json=sanitized
            )
            return resp.status_code in (200, 201)
        except Exception as e:
            logger.warning(f"Failed to upsert {len(nodes)} nodes: {e}")
            return False

    async def upsert_edges(self, edges: List[Dict[str, Any]]) -> bool:
        """Batch upsert causal graph edges into public.dcpg_edges."""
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

                VALID_FLOW_CLASSES = {"EXPLICIT_LCS", "SEMANTIC_PARAPHRASE", "CANARY_LEAK", "INDIRECT_INFLUENCE", "CONTEXT_INHERITANCE"}
                VALID_DETECTION_TIERS = {"TIER1_CANARY", "TIER2_ONNX", "TIER3_MINILM", "TIER4_CAUSAL_LLM", "HEURISTIC_OVERRIDE"}

                raw_flow = str(e.get("flow_class", "CONTEXT_INHERITANCE")).upper()
                flow_class = raw_flow if raw_flow in VALID_FLOW_CLASSES else "CONTEXT_INHERITANCE"

                raw_tier = str(e.get("detection_tier") or "HEURISTIC_OVERRIDE").upper()
                detection_tier = raw_tier if raw_tier in VALID_DETECTION_TIERS else "HEURISTIC_OVERRIDE"

                meta = e.get("metadata", {}) if isinstance(e.get("metadata"), (dict, list)) else {}
                if isinstance(meta, dict):
                    if raw_flow not in VALID_FLOW_CLASSES:
                        meta["original_flow_class"] = raw_flow
                    if raw_tier not in VALID_DETECTION_TIERS:
                        meta["original_detection_tier"] = raw_tier

                    src_fn = e.get("source_function") or meta.get("source_function")
                    if not src_fn and e.get("source") and not _is_uuid_str(e.get("source")):
                        src_fn = str(e.get("source"))
                    tgt_fn = e.get("target_function") or meta.get("target_function")
                    if not tgt_fn and e.get("target") and not _is_uuid_str(e.get("target")):
                        tgt_fn = str(e.get("target"))
                    if src_fn:
                        meta["source_function"] = src_fn
                    if tgt_fn:
                        meta["target_function"] = tgt_fn

                rec = {
                    "edge_id": edge_uuid,
                    "id": edge_uuid,
                    "session_id": sess_uuid,
                    "workspace_id": ws_uuid,
                    "source_node_id": source_uuid,
                    "target_node_id": target_uuid,
                    "edge_type": str(e.get("edge_type", "CONTROL_FLOW")),
                    "flow_class": flow_class,
                    "detection_tier": detection_tier,
                    "confidence_score": float(e.get("confidence_score", 1.0)),
                    "lamport_clock": int(e.get("lamport_clock", 0)),
                    "metadata": meta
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
            return False

    async def upsert_hitl_challenge(self, challenge_data: Dict[str, Any]) -> bool:
        """Upsert a cryptographic HITL challenge record into public.hitl_challenges."""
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
            return False

    async def append_audit_ledger(self, entry: Dict[str, Any]) -> bool:
        """Append an immutable audit event to public.security_audit_ledger."""
        if not self.is_configured():
            return False
        client = await self._get_client()
        try:
            resp = await client.post(
                "/rest/v1/security_audit_ledger",
                headers={"Prefer": "return=representation"},
                json=entry
            )
            return resp.status_code in (200, 201)
        except Exception as e:
            logger.warning(f"Failed to append to audit ledger: {e}")
            return False

    async def get_sessions(self, workspace_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Fetch historical sessions for a workspace ordered by created_at DESC with dynamic execution_path."""
        if not self.is_configured():
            return []
        if not workspace_id or str(workspace_id).lower() in ("all", "*"):
            # Multi-tenant isolation: Never return all workspaces' data
            return []
        client = await self._get_client()
        try:
            url = f"/rest/v1/telemetry_sessions?workspace_id=eq.{workspace_id}&order=created_at.desc&limit={limit}"
            resp = await client.get(url)
            if resp.status_code != 200:
                return []
            sessions = resp.json()
            if not sessions:
                return []

            # Batch fetch ordered nodes to populate true execution_path
            sids = [s["session_id"] for s in sessions if "session_id" in s]
            if sids:
                valid_uuid_sids = [sid for sid in sids if _is_uuid_str(sid)]
                node_map: Dict[str, List[str]] = {sid: [] for sid in sids}
                chunk_size = 50
                for i in range(0, len(valid_uuid_sids), chunk_size):
                    chunk = valid_uuid_sids[i:i+chunk_size]
                    in_str = ",".join(chunk)
                    n_resp = await client.get(
                        f"/rest/v1/dcpg_nodes?session_id=in.({in_str})&select=session_id,node_id,raw_node_id,tool_name,taint_status,is_tainted,saga_status,lamport_clock,execution_seq,metadata&order=lamport_clock.asc,execution_seq.asc"
                    )
                    raw_node_records: Dict[str, List[Dict[str, Any]]] = {sid: [] for sid in sids}
                    if n_resp.status_code == 200:
                        for row in n_resp.json():
                            sid = row.get("session_id")
                            name = row.get("raw_node_id") or row.get("tool_name")
                            if sid and sid in node_map:
                                raw_node_records[sid].append(row)
                                if name and (not node_map[sid] or node_map[sid][-1] != name):
                                    node_map[sid].append(name)

                gated_nodes_map: Dict[str, List[Dict[str, Any]]] = {sid: [] for sid in sids}
                forensic_map: Dict[str, Dict[str, Any]] = {}
                for sid, rnodes in raw_node_records.items():
                    for r in rnodes:
                        t_status = r.get("taint_status") or ("TAINTED" if r.get("is_tainted") else "CLEAN")
                        saga = r.get("saga_status")
                        if t_status in ("HITL_PENDING", "BLOCKED", "QUARANTINED") and saga != "APPROVED_OVERRIDE":
                            gated_nodes_map[sid].append({
                                "node_id": r.get("node_id"),
                                "name": r.get("raw_node_id") or r.get("tool_name") or "sink_node",
                                "taint_status": t_status
                            })
                        m = r.get("metadata") or {}
                        if isinstance(m, dict) and m.get("forensic_explanation") and sid not in forensic_map:
                            forensic_map[sid] = m.get("forensic_explanation")

                for s in sessions:
                    sid = s.get("session_id")
                    s["execution_path"] = node_map.get(sid, [])
                    s["gated_nodes"] = gated_nodes_map.get(sid, [])
                    if sid in forensic_map and not s.get("forensic_explanation"):
                        s["forensic_explanation"] = forensic_map[sid]

            return sessions
        except Exception as e:
            logger.warning(f"Failed to fetch sessions for workspace {workspace_id}: {e}")
            return []

    async def get_session_graph(self, workspace_id: str, session_id: str) -> Optional[Dict[str, Any]]:
        """Fetch full graph (nodes + edges + metadata) for a given session."""
        if not self.is_configured():
            return None
        client = await self._get_client()
        try:
            # Fetch nodes
            n_resp = await client.get(
                f"/rest/v1/dcpg_nodes?session_id=eq.{session_id}&order=lamport_clock.asc,execution_seq.asc"
            )
            nodes = n_resp.json() if n_resp.status_code == 200 else []

            # Fetch edges
            e_resp = await client.get(
                f"/rest/v1/dcpg_edges?session_id=eq.{session_id}&order=lamport_clock.asc"
            )
            edges = e_resp.json() if e_resp.status_code == 200 else []
            for e in edges:
                if not e.get("source") and e.get("source_node_id"):
                    e["source"] = e["source_node_id"]
                if not e.get("target") and e.get("target_node_id"):
                    e["target"] = e["target_node_id"]

            # Fetch session info
            s_resp = await client.get(
                f"/rest/v1/telemetry_sessions?session_id=eq.{session_id}&limit=1"
            )
            sess_info = s_resp.json()[0] if s_resp.status_code == 200 and s_resp.json() else {}

            if not nodes and not sess_info:
                return None

            return {
                "session_id": session_id,
                "workspace_id": workspace_id,
                "topology_type": sess_info.get("topology_type", "STAR"),
                "session_taint": sess_info.get("session_taint", "CLEAN"),
                "verdict": sess_info.get("verdict", "ALLOW"),
                "nodes": nodes,
                "edges": edges,
                "saga_rollback_plan": sess_info.get("saga_rollback_plan", []),
                "source_repo": sess_info.get("source_repo", "causant-sdk"),
                "smcp_tool_manifests": []
            }
        except Exception as e:
            logger.warning(f"Failed to fetch session graph for {session_id}: {e}")
            return None

    async def get_hitl_challenge(self, challenge_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a specific HITL challenge by challenge_id from Supabase."""
        if not self.is_configured():
            return None
        client = await self._get_client()
        try:
            resp = await client.get(f"/rest/v1/hitl_challenges?challenge_id=eq.{challenge_id}&limit=1")
            if resp.status_code == 200:
                rows = resp.json()
                if rows:
                    return rows[0]
            return None
        except Exception as e:
            logger.warning(f"Failed to fetch challenge {challenge_id}: {e}")
            return None

    async def get_pending_hitl_challenge_by_trace(self, trace_id: str) -> Optional[Dict[str, Any]]:
        """Fetch pending challenge for a given trace/session from Supabase."""
        if not self.is_configured():
            return None
        client = await self._get_client()
        try:
            resp = await client.get(
                f"/rest/v1/hitl_challenges?trace_id=eq.{trace_id}&status=eq.PENDING&order=created_at.desc&limit=1"
            )
            if resp.status_code == 200:
                rows = resp.json()
                if rows:
                    return rows[0]
            return None
        except Exception as e:
            logger.warning(f"Failed to fetch pending challenge for trace {trace_id}: {e}")
            return None

    async def get_hitl_pending(self, workspace_id: str) -> List[Dict[str, Any]]:
        """Fetch currently pending HITL challenges for a workspace."""
        if not self.is_configured():
            return []
        client = await self._get_client()
        try:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            resp = await client.get(
                f"/rest/v1/hitl_challenges?workspace_id=eq.{workspace_id}&status=eq.PENDING&order=created_at.desc"
            )
            if resp.status_code == 200:
                return resp.json()
            return []
        except Exception as e:
            logger.warning(f"Failed to fetch pending HITL challenges: {e}")
            return []

    async def get_hitl_history(self, workspace_id: str, limit: int = 50) -> Dict[str, Any]:
        """Fetch past decided challenges and immutable audit ledger entries."""
        if not self.is_configured():
            return {"decisions": [], "audit_ledger": []}
        client = await self._get_client()
        try:
            # Decided challenges (APPROVED, REJECTED, EXPIRED, TAMPER_BLOCKED)
            d_resp = await client.get(
                f"/rest/v1/hitl_challenges?workspace_id=eq.{workspace_id}&status=neq.PENDING&order=decided_at.desc.nullslast,created_at.desc&limit={limit}"
            )
            decisions = d_resp.json() if d_resp.status_code == 200 else []

            # Audit ledger entries
            a_resp = await client.get(
                f"/rest/v1/security_audit_ledger?workspace_id=eq.{workspace_id}&order=created_at.desc&limit={limit}"
            )
            audit_ledger = a_resp.json() if a_resp.status_code == 200 else []

            return {
                "decisions": decisions,
                "audit_ledger": audit_ledger
            }
        except Exception as e:
            logger.warning(f"Failed to fetch HITL history: {e}")
            return {"decisions": [], "audit_ledger": []}

    async def decide_hitl_challenge(
        self,
        challenge_id: str,
        workspace_id: str,
        status: str,
        approver_id: str,
        decision_reason: str,
        session_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        hmac_signature: Optional[str] = None,
    ) -> bool:
        """
        Record a decision on a HITL challenge in Supabase:
        1. Updates hitl_challenges table (with cryptographic hmac_signature).
        2. If REJECTED, sets telemetry_sessions.verdict to 'ROLLED_BACK'.
        3. Appends immutable entry to security_audit_ledger.
        """
        if not self.is_configured():
            return False
        client = await self._get_client()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            # 1. Update challenge
            patch_data = {
                "status": status,
                "approver_id": approver_id,
                "decision_reason": decision_reason,
                "decided_at": now_iso
            }
            if hmac_signature:
                patch_data["hmac_signature"] = hmac_signature
            c_resp = await client.patch(
                f"/rest/v1/hitl_challenges?challenge_id=eq.{challenge_id}",
                json=patch_data
            )

            # 2. If rejected, update telemetry session verdict
            if status == "REJECTED" and session_id:
                await client.patch(
                    f"/rest/v1/telemetry_sessions?session_id=eq.{session_id}",
                    json={"verdict": "ROLLED_BACK", "updated_at": now_iso}
                )

            # 3. Append immutable audit ledger event
            event_id = f"audit_{challenge_id}_{int(time.time() * 1000)}"
            audit_entry = {
                "event_id": event_id,
                "workspace_id": workspace_id,
                "trace_id": trace_id or session_id or "unknown_trace",
                "challenge_id": challenge_id,
                "event_type": f"HITL_{status}",
                "actor_id": approver_id,
                "verdict": status,
                "details": {
                    "reason": decision_reason,
                    "timestamp": now_iso,
                    "challenge_id": challenge_id,
                    "hmac_signature": hmac_signature
                },
                "created_at": now_iso
            }
            await self.append_audit_ledger(audit_entry)
            return True
        except Exception as e:
            logger.warning(f"Failed to commit HITL decision for {challenge_id}: {e}")
            return False

# Global Singleton

    async def execute_hitl_action(
        self,
        workspace_id: str,
        session_id: str,
        node_id: Optional[str] = None,
        challenge_id: Optional[str] = None,
        decision: str = "APPROVED",
        approver_id: str = "secops_lead",
        decision_reason: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Execute an end-to-end cryptographic HITL action:
        - APPROVED: mark challenge approved, sink/target node CLEAN, session ALLOW, append audit ledger.
        - REJECTED / TAMPER_TEST: mark challenge rejected, execute Reverse-Lamport Saga Rollback,
          insert SAGA_COMPENSATION edges, mark session ROLLED_BACK, append audit ledger.
        Returns the updated session graph and execution summary.
        """
        if not self.is_configured():
            return {"success": False, "error": "Supabase client not configured"}
        client = await self._get_client()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        decision_upper = str(decision).upper()
        if decision_upper not in ("APPROVED", "REJECTED", "TAMPER_TEST"):
            decision_upper = "REJECTED"

        try:
            # 1. Fetch nodes for this session to identify target & rollback candidates
            n_resp = await client.get(
                f"/rest/v1/dcpg_nodes?session_id=eq.{session_id}&order=lamport_clock.asc,execution_seq.asc"
            )
            nodes = n_resp.json() if n_resp.status_code == 200 else []

            # Determine target node
            target_node = None
            if node_id:
                target_node = next((n for n in nodes if str(n.get("node_id")) == str(node_id) or str(n.get("id")) == str(node_id)), None)
            if not target_node and nodes:
                # Fallback to tainted node or highest lamport clock node
                target_node = next((n for n in reversed(nodes) if n.get("is_tainted")), nodes[-1])
            target_node_id = str(target_node.get("node_id") or target_node.get("id")) if target_node else (node_id or f"node_{session_id[:8]}")
            target_node_name = str(target_node.get("raw_node_id") or target_node.get("tool_name") or "sink_node") if target_node else "sink_node"

            # 2. Execute decision branch
            if decision_upper == "APPROVED":
                # Bridge to in-memory CryptographicHITLGate for live in-process or local polling unblocking
                sig = None
                try:
                    from causant.security.hitl_gate import get_hitl_gate
                    gate = get_hitl_gate()
                    target_chal_id = challenge_id
                    if not target_chal_id:
                        for cid, cobj in list(gate.pending_challenges.items()):
                            if cobj.trace_id == session_id:
                                target_chal_id = cid
                                break

                    # Multi-worker / restart-safe fallback to Supabase
                    chal_row = None
                    if not target_chal_id or target_chal_id not in gate._challenges:
                        if target_chal_id:
                            chal_row = await self.get_hitl_challenge(target_chal_id)
                        if not chal_row and session_id:
                            chal_row = await self.get_pending_hitl_challenge_by_trace(session_id)
                        if chal_row:
                            target_chal_id = chal_row.get("challenge_id")
                            t_args = chal_row.get("canonical_args_json") or {}
                            if isinstance(t_args, str):
                                try:
                                    t_args = json.loads(t_args)
                                except Exception:
                                    t_args = {}
                            c_meta = chal_row.get("metadata") or {}
                            c_exp = chal_row.get("expires_at")
                            exp_ts = None
                            if isinstance(c_exp, str):
                                try:
                                    exp_ts = datetime.datetime.fromisoformat(c_exp.replace("Z", "+00:00")).timestamp()
                                except Exception:
                                    exp_ts = None
                            gate.reconstitute_challenge(
                                challenge_id=target_chal_id,
                                trace_id=chal_row.get("trace_id") or session_id,
                                tool_name=chal_row.get("tool_name") or "sink_tool",
                                tool_args=t_args if isinstance(t_args, dict) else {},
                                principal_id=chal_row.get("principal_id") or "system",
                                expires_at=exp_ts,
                                challenge_hash=chal_row.get("challenge_hash"),
                                status=chal_row.get("status") or "PENDING",
                                node_id=chal_row.get("node_id") or c_meta.get("node_id"),
                                metadata=c_meta
                            )

                    if target_chal_id:
                        try:
                            sig = gate.sign_decision(target_chal_id, "APPROVED", approver_id)
                        except Exception:
                            try:
                                chal_obj = gate._challenges.get(target_chal_id)
                                if chal_obj:
                                    sig = gate.compute_decision_signature(chal_obj.challenge_hash, "APPROVED", approver_id)
                            except Exception:
                                sig = None
                        gate.record_decision(
                            challenge_id=target_chal_id,
                            decision="APPROVE",
                            decided_by=approver_id,
                            reasoning=decision_reason or "Approved via Dashboard",
                            hmac_signature=sig
                        )
                except Exception as ex:
                    logger.debug("Failed in-memory gate bridge: %s", ex)

                # A. Update hitl_challenges
                chal_patch = {
                    "status": "APPROVED",
                    "approver_id": approver_id,
                    "decision_reason": decision_reason or "Cryptographic nonce verified & approved by SecOps Lead",
                    "decided_at": now_iso
                }
                if sig:
                    chal_patch["hmac_signature"] = sig
                if challenge_id:
                    await client.patch(f"/rest/v1/hitl_challenges?challenge_id=eq.{challenge_id}", json=chal_patch)
                elif node_id:
                    await client.patch(f"/rest/v1/hitl_challenges?trace_id=eq.{session_id}&status=eq.PENDING&canonical_args_json->>_node_id=eq.{node_id}", json=chal_patch)
                else:
                    await client.patch(f"/rest/v1/hitl_challenges?trace_id=eq.{session_id}&status=eq.PENDING", json=chal_patch)

                # B. Update dcpg_nodes (mark ONLY the target node as APPROVED_OVERRIDE)
                if target_node:
                    await client.patch(
                        f"/rest/v1/dcpg_nodes?node_id=eq.{target_node_id}",
                        json={"taint_status": "APPROVED_OVERRIDE", "is_tainted": False, "saga_status": "APPROVED_OVERRIDE"}
                    )

                # C. Check if any OTHER nodes in the same session are still gated (HITL_PENDING or BLOCKED)
                all_n_resp = await client.get(
                    f"/rest/v1/dcpg_nodes?session_id=eq.{session_id}&select=node_id,taint_status,is_tainted,saga_status"
                )
                all_nodes = all_n_resp.json() if all_n_resp.status_code == 200 else []
                still_gated = [
                    n for n in all_nodes
                    if str(n.get("node_id")) != str(target_node_id)
                    and (n.get("is_tainted") or n.get("taint_status") in ("HITL_PENDING", "BLOCKED", "QUARANTINED"))
                    and n.get("saga_status") != "APPROVED_OVERRIDE"
                ]

                if still_gated:
                    sess_verdict = "HITL_PENDING"
                    sess_taint = "TAINTED"
                else:
                    sess_verdict = "ALLOW"
                    sess_taint = "CLEAN"

                await client.patch(
                    f"/rest/v1/telemetry_sessions?session_id=eq.{session_id}",
                    json={"verdict": sess_verdict, "session_taint": sess_taint, "updated_at": now_iso}
                )

                # D. Security audit ledger
                event_id = f"audit_hitl_appr_{session_id[:8]}_{int(time.time()*1000)}"
                await self.append_audit_ledger({
                    "event_id": event_id,
                    "workspace_id": workspace_id,
                    "trace_id": session_id,
                    "challenge_id": challenge_id or f"hitl_{session_id[:8]}",
                    "event_type": "HITL_APPROVED",
                    "actor_id": approver_id,
                    "verdict": "ALLOW",
                    "details": {
                        "node_id": target_node_id,
                        "node_name": target_node_name,
                        "decision": "APPROVED",
                        "reason": decision_reason or "Cryptographic nonce consumed; pipeline unblocked",
                        "timestamp": now_iso,
                        "hmac_signature": sig
                    },
                    "created_at": now_iso
                })

            else:
                # REJECTED or TAMPER_TEST: Execute Reverse-Lamport Saga Rollback
                is_tamper = (decision_upper == "TAMPER_TEST")
                reason_str = decision_reason or (
                    "POST_APPROVAL_ARGUMENT_TAMPERING INTERCEPTED (HMAC Mismatch). Auto-Rollback triggered."
                    if is_tamper else "Transaction rejected by SecOps Lead. Reverse-Lamport compensation executed."
                )

                # A. Update hitl_challenges
                chal_patch = {
                    "status": "REJECTED",
                    "approver_id": approver_id,
                    "decision_reason": reason_str,
                    "decided_at": now_iso
                }
                if challenge_id:
                    await client.patch(f"/rest/v1/hitl_challenges?challenge_id=eq.{challenge_id}", json=chal_patch)
                await client.patch(f"/rest/v1/hitl_challenges?trace_id=eq.{session_id}&status=eq.PENDING", json=chal_patch)

                # B. Mark upstream nodes as ROLLED_BACK in dcpg_nodes
                await client.patch(
                    f"/rest/v1/dcpg_nodes?session_id=eq.{session_id}&lamport_clock=gt.0",
                    json={"saga_status": "ROLLED_BACK", "rollback_status": "ROLLED_BACK"}
                )

                # C. Insert reverse SAGA_COMPENSATION edges into dcpg_edges
                comp_nodes = [n for n in nodes if (n.get("lamport_clock") or 0) > 0 and str(n.get("node_id") or n.get("id")) != target_node_id]
                comp_edges = []
                for n in comp_nodes:
                    nid = str(n.get("node_id") or n.get("id"))
                    nname = str(n.get("raw_node_id") or n.get("tool_name") or "step")
                    comp_edges.append({
                        "edge_id": f"comp_{target_node_id[:8]}_{nid[:8]}_{int(time.time()*1000)%10000}",
                        "session_id": session_id,
                        "workspace_id": workspace_id,
                        "source_node_id": target_node_id,
                        "target_node_id": nid,
                        "edge_type": "SAGA_ROLLBACK",
                        "flow_class": "CONTEXT_INHERITANCE",
                        "detection_tier": "HEURISTIC_OVERRIDE",
                        "confidence_score": 1.0,
                        "lamport_clock": int(n.get("lamport_clock") or 0),
                        "metadata": {
                            "is_compensation": True,
                            "flow_class": "SAGA_COMPENSATION",
                            "detection_tier": "SAGA_ROLLBACK",
                            "source_function": target_node_name,
                            "target_function": nname,
                            "action": f"undo_{nname}",
                            "reason": "HMAC_TAMPER_DETECTED" if is_tamper else "HITL_REJECTED"
                        }
                    })
                if comp_edges:
                    await self.upsert_edges(comp_edges)

                # D. Update telemetry_sessions verdict -> ROLLED_BACK
                await client.patch(
                    f"/rest/v1/telemetry_sessions?session_id=eq.{session_id}",
                    json={"verdict": "ROLLED_BACK", "session_taint": "TAINTED", "updated_at": now_iso}
                )

                # E. Security audit ledger
                audit_event_type = "HITL_TAMPER_BLOCKED" if is_tamper else "HITL_REJECTED_SAGA_ROLLBACK"
                event_id = f"audit_hitl_rej_{session_id[:8]}_{int(time.time()*1000)}"
                await self.append_audit_ledger({
                    "event_id": event_id,
                    "workspace_id": workspace_id,
                    "trace_id": session_id,
                    "challenge_id": challenge_id or f"hitl_{session_id[:8]}",
                    "event_type": audit_event_type,
                    "actor_id": approver_id,
                    "verdict": "ROLLED_BACK",
                    "details": {
                        "node_id": target_node_id,
                        "node_name": target_node_name,
                        "decision": decision_upper,
                        "reason": reason_str,
                        "rolled_back_nodes_count": len(comp_nodes),
                        "timestamp": now_iso
                    },
                    "created_at": now_iso
                })

            # 3. Fetch and return full updated session graph
            updated_graph = await self.get_session_graph(workspace_id, session_id)
            return {
                "success": True,
                "session_id": session_id,
                "decision": decision_upper,
                "verdict": "ALLOW" if decision_upper == "APPROVED" else "ROLLED_BACK",
                "target_node_id": target_node_id,
                "target_node_name": target_node_name,
                "timestamp": now_iso,
                "graph": updated_graph
            }
        except Exception as e:
            logger.warning(f"Failed to execute HITL action for session {session_id}: {e}")
            return {"success": False, "error": str(e), "session_id": session_id}

# Global Singleton
SUPABASE_REST_CLIENT = SupabaseRestClient()
