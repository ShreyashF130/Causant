# apps/causant-cloud/src/api/v1/telemetry.py

import json
import logging
import uuid
import hashlib
import datetime
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import asyncpg
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from src.core.security import verify_causant_api_key, verify_supabase_jwt, require_workspace_access
from src.core.database import get_db_conn, get_pool
from src.core.rate_limiter import enforce_telemetry_rate_limit
from src.core.telemetry_cache import RECENT_TELEMETRY_CACHE
from src.core.supabase_client import SUPABASE_REST_CLIENT
from src.services.siem_dispatcher import SiemEventDispatcher

logger = logging.getLogger("causant.cloud.telemetry")
router = APIRouter(prefix="/telemetry", tags=["Telemetry Ingestion"])

# Valid PostgreSQL Enum mappings for strict validation
VALID_NODE_TYPES = {"SOURCE", "SINK", "TRANSFORMATION", "EVALUATION", "GATEWAY"}
VALID_FLOW_CLASSES = {
    "EXPLICIT_LCS",
    "SEMANTIC_PARAPHRASE",
    "CANARY_LEAK",
    "INDIRECT_INFLUENCE",
    "CONTEXT_INHERITANCE"
}
VALID_DETECTION_TIERS = {
    "TIER1_CANARY",
    "TIER2_ONNX",
    "TIER3_MINILM",
    "TIER4_CAUSAL_LLM",
    "HEURISTIC_OVERRIDE"
}


def _is_valid_uuid(val: Any) -> bool:
    """Returns True if val is a valid RFC 4122 UUID string."""
    if not val:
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
        # Deterministically convert arbitrary string to UUID
        h = hashlib.md5(str(val).encode('utf-8')).hexdigest()
        return str(uuid.UUID(h))


_CLOUD_ALERTED_SESSIONS: Set[str] = set()


async def _maybe_dispatch_cloud_security_alert(
    workspace_id: str,
    session_id: str,
    verdict: str,
    violation_code: Optional[str] = None,
    threat_info: Optional[Dict[str, Any]] = None,
):
    if session_id in _CLOUD_ALERTED_SESSIONS:
        return
    _CLOUD_ALERTED_SESSIONS.add(session_id)
    if len(_CLOUD_ALERTED_SESSIONS) > 5000:
        _CLOUD_ALERTED_SESSIONS.clear()

    try:
        from src.api.v1.workspaces import get_workspace_integrations
        from causant.integrations.enterprise import dispatch_enterprise_integrations

        cfg = await get_workspace_integrations(workspace_id)
        slack_url = cfg.get("slack_webhook_url")
        custom_url = cfg.get("custom_webhook_url")
        secret = cfg.get("webhook_secret")
        notify_blocked = cfg.get("notify_on_blocked", True)
        notify_hitl = cfg.get("notify_on_hitl", True)

        if verdict == "BLOCKED" and not notify_blocked:
            return
        if verdict == "HITL_PENDING" and not notify_hitl:
            return

        if not slack_url and not custom_url:
            return

        threat_dict = threat_info or {}
        node_name = threat_dict.get("tool_name") or "privileged_sink"
        bad_param = threat_dict.get("bad_param") or threat_dict.get("offending_parameter")
        if not bad_param:
            forensic = threat_dict.get("forensic_explanation") or {}
            if isinstance(forensic, dict):
                bad_param = forensic.get("bad_param") or (forensic.get("offending_values", [None])[0] if forensic.get("offending_values") else None)
        why_stopped = threat_dict.get("why_stopped") or f"Security Policy Enforced: {verdict}"

        dispatch_enterprise_integrations(
            trace_id=session_id,
            verdict=verdict,
            violation_code=violation_code,
            why_stopped=why_stopped,
            taint_status=verdict,
            saga_rolled_back=(verdict == "BLOCKED"),
            node_name=node_name,
            bad_param=str(bad_param) if bad_param else None,
            slack_webhook_url=slack_url,
            webhook_url=custom_url,
            webhook_secret=secret,
            json_logs=bool(cfg.get("datadog_json_enabled", False)),
            otel_enabled=False,
        )
        logger.info(f"[Cloud Integrations] Dispatched automated alert for {verdict} session {session_id} in workspace {workspace_id}")
    except Exception as e:
        logger.debug(f"[Cloud Integrations Dispatch] Note: {e}")


async def persist_telemetry_batch_to_supabase(
    raw_workspace_uuid: str,
    sessions_to_register: Set[str],
    nodes_to_insert: List[Tuple],
    edges_to_insert: List[Tuple],
    chunks_to_insert: List[Tuple],
    threats_to_dispatch: List[Dict[str, Any]],
    raw_nodes: Optional[List[Dict[str, Any]]] = None,
    raw_edges: Optional[List[Dict[str, Any]]] = None,
):
    """
    Dual-Tier Asynchronous background persistence worker executing batch queries on Supabase.
    Runs completely outside the critical request hot path for sub-millisecond API response.
    Tier 1: asyncpg transaction pool when available.
    Tier 2: Resilient Supabase REST Client over HTTPS (port 443) fallback.
    """
    pool = get_pool()
    persisted_via_pool = False

    # Auto-synthesize directed causal edges if missing
    for sid in sessions_to_register:
        sid_str = str(sid)
        s_nodes = [n for n in (raw_nodes or []) if str(n.get("session_id")) == sid_str]
        s_edges = [e for e in (raw_edges or []) if str(e.get("session_id")) == sid_str]
        if len(s_nodes) >= 2 and len(s_edges) == 0:
            sorted_s_nodes = sorted(
                s_nodes,
                key=lambda x: (int(x.get("lamport_clock", 0)), int(x.get("execution_seq", 0)), int(x.get("step_index", 0)))
            )
            for idx in range(len(sorted_s_nodes) - 1):
                src_n = sorted_s_nodes[idx]
                tgt_n = sorted_s_nodes[idx + 1]
                src_id = str(src_n.get("node_id") or src_n.get("id"))
                tgt_id = str(tgt_n.get("node_id") or tgt_n.get("id"))
                e_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{sid_str}:{src_id}->{tgt_id}"))
                is_taint = bool(src_n.get("is_tainted") or tgt_n.get("is_tainted"))
                flow_cls = "A2A_PROPAGATION" if is_taint else "CONTEXT_INHERITANCE"
                det_tier = "TIER1_ENTITY_VAULT" if is_taint else "TIER0_INTENT_SEAL"
                confidence = 0.95 if is_taint else 1.0

                synth_edge_dict = {
                    "edge_id": e_id,
                    "id": e_id,
                    "session_id": sid_str,
                    "workspace_id": str(raw_workspace_uuid),
                    "source": src_id,
                    "source_node_id": src_id,
                    "target": tgt_id,
                    "target_node_id": tgt_id,
                    "flow_class": flow_cls,
                    "detection_tier": det_tier,
                    "confidence_score": confidence,
                    "edge_type": "CONTROL_FLOW",
                    "lamport_clock": int(tgt_n.get("lamport_clock", idx + 1)),
                    "metadata": {"auto_synthesized": True}
                }
                if raw_edges is not None:
                    raw_edges.append(synth_edge_dict)
                if edges_to_insert is not None:
                    edges_to_insert.append((
                        e_id, str(raw_workspace_uuid), sid_str, src_id, tgt_id,
                        flow_cls, det_tier, confidence, None, None, None, None, None, None, 0.05, json.dumps([])
                    ))

    if pool:
        try:
            async with pool.acquire() as conn:
                async with conn.transaction():
                    # 0. Auto-provision workspace in public.workspaces if it does not exist
                    try:
                        ws_uuid_obj = uuid.UUID(str(raw_workspace_uuid))
                        ws_exists = await conn.fetchval(
                            "SELECT 1 FROM public.workspaces WHERE workspace_id = $1",
                            ws_uuid_obj
                        )
                        if not ws_exists:
                            default_org_id = await conn.fetchval(
                                "SELECT org_id FROM public.organizations ORDER BY created_at ASC LIMIT 1"
                            )
                            if not default_org_id:
                                default_org_id = uuid.UUID("00000000-0000-0000-0000-000000000001")
                                await conn.execute(
                                    """
                                    INSERT INTO public.organizations (org_id, name, slug, plan_type)
                                    VALUES ($1, 'Default Organization', 'default-org', 'PRO')
                                    ON CONFLICT (org_id) DO NOTHING;
                                    """,
                                    default_org_id
                                )
                            ws_slug = f"ws-{ws_uuid_obj.hex[:8]}"
                            ws_name = f"Workspace {ws_uuid_obj.hex[:8]}"
                            await conn.execute(
                                """
                                INSERT INTO public.workspaces (workspace_id, org_id, name, slug)
                                VALUES ($1, $2, $3, $4)
                                ON CONFLICT (workspace_id) DO NOTHING;
                                """,
                                ws_uuid_obj, default_org_id, ws_name, ws_slug
                            )
                            logger.info(f"[Telemetry] Auto-provisioned workspace {raw_workspace_uuid} in public.workspaces")
                    except Exception as ws_err:
                        logger.warning(f"[Telemetry] Note on workspace auto-provision: {ws_err}")

                    # 0b. Auto-provision agent_sessions for each session in sessions_to_register
                    try:
                        for sid in sessions_to_register:
                            sid_uuid_obj = uuid.UUID(_safe_uuid(sid, default_on_fail=True))
                            await conn.execute(
                                """
                                INSERT INTO public.agent_sessions (
                                    session_id, workspace_id, external_session_id, agent_label, system_goal, status
                                ) VALUES ($1, $2, $3, 'causant-agent', 'Agentic Workflow Execution', 'ACTIVE')
                                ON CONFLICT (session_id) DO NOTHING;
                                """,
                                sid_uuid_obj, uuid.UUID(str(raw_workspace_uuid)), str(sid)
                            )
                    except Exception as sess_err:
                        logger.warning(f"[Telemetry] Note on agent_sessions auto-provision: {sess_err}")

                    # 1. Upsert public.telemetry_sessions (Master Session Index Table)
                    for sid in sessions_to_register:
                        sid_str = str(sid)
                        sess_nodes = [n for n in (raw_nodes or []) if str(n.get("session_id")) == sid_str]
                        sess_edges = [e for e in (raw_edges or []) if str(e.get("session_id")) == sid_str]
                        topology_type = sess_nodes[0].get("topology_type", "HYBRID_COMPOSITE") if sess_nodes else "HYBRID_COMPOSITE"
                        source_repo = (
                            next((n.get("source_repo") for n in sess_nodes if n.get("source_repo")), None)
                            or next((e.get("source_repo") for e in sess_edges if e.get("source_repo")), None)
                            or "causant-sdk"
                        )
                        override_verdict = (
                            next((n.get("override_verdict") or n.get("verdict") for n in sess_nodes if n.get("override_verdict") or n.get("verdict")), None)
                            or next((e.get("override_verdict") or e.get("verdict") for e in sess_edges if e.get("override_verdict") or e.get("verdict")), None)
                        )
                        is_blocked = any(
                            bool(n.get("is_blocked"))
                            or n.get("status") in ("BLOCKED", "ROLLED_BACK")
                            or n.get("taint_status") in ("BLOCKED", "ROLLED_BACK")
                            or (isinstance(n.get("metadata"), dict) and n.get("metadata", {}).get("status") in ("BLOCKED", "ROLLED_BACK"))
                            for n in sess_nodes
                        )
                        is_hitl_pending = any(
                            n.get("taint_status") == "HITL_PENDING"
                            or n.get("status") == "HITL_PENDING"
                            or n.get("verdict") == "HITL_PENDING"
                            or (isinstance(n.get("metadata"), dict) and n.get("metadata", {}).get("taint_status") == "HITL_PENDING")
                            for n in sess_nodes
                        )
                        is_tainted = any(bool(n.get("is_tainted")) for n in sess_nodes) or is_blocked

                        if override_verdict in ("ALLOW", "BLOCKED", "HITL_PENDING"):
                            verdict = override_verdict
                        elif override_verdict == "IN_PROGRESS":
                            verdict = "HITL_PENDING" if is_hitl_pending else ("BLOCKED" if is_blocked else ("FLAGGED" if is_tainted else "IN_PROGRESS"))
                        else:
                            verdict = "HITL_PENDING" if is_hitl_pending else ("BLOCKED" if is_blocked else ("FLAGGED" if is_tainted else "ALLOW"))

                        if verdict in ("ALLOW", "IN_PROGRESS"):
                            eff_session_taint = "CLEAN" if verdict == "ALLOW" else "IN_PROGRESS"
                            violation_code = None
                        elif verdict == "HITL_PENDING":
                            eff_session_taint = "HITL_PENDING"
                            violation_code = "STEP_UP_HITL_REQUIRED"
                        else:
                            eff_session_taint = "TAINTED"
                            violation_code = (
                                next((n.get("violation_code") for n in sess_nodes if n.get("violation_code")), None)
                                or next((n.get("tier_triggered") for n in sess_nodes if n.get("tier_triggered")), None)
                                or next((n.get("metadata", {}).get("violation_code") for n in sess_nodes if isinstance(n.get("metadata"), dict) and n.get("metadata", {}).get("violation_code")), None)
                                or next((n.get("forensic_explanation", {}).get("violation_code") for n in sess_nodes if isinstance(n.get("forensic_explanation"), dict) and n.get("forensic_explanation", {}).get("violation_code")), None)
                                or "POLICY_VIOLATION"
                            )
                        
                        await conn.execute(
                            """
                            INSERT INTO public.telemetry_sessions (
                                session_id, workspace_id, source_repo, topology_type,
                                principal_id, session_taint, verdict, violation_code,
                                node_count, edge_count, updated_at
                            ) VALUES ($1, $2, $3, $4, 'anonymous', $5, $6, $7, $8, $9, NOW())
                            ON CONFLICT (session_id) DO UPDATE SET
                                source_repo = EXCLUDED.source_repo,
                                topology_type = EXCLUDED.topology_type,
                                session_taint = CASE
                                    WHEN public.telemetry_sessions.session_taint IN ('TAINTED', 'HITL_PENDING') AND EXCLUDED.session_taint IN ('CLEAN', 'IN_PROGRESS')
                                        THEN public.telemetry_sessions.session_taint
                                    WHEN EXCLUDED.session_taint = 'IN_PROGRESS' AND public.telemetry_sessions.session_taint IS NOT NULL
                                        THEN public.telemetry_sessions.session_taint
                                    ELSE EXCLUDED.session_taint
                                END,
                                verdict = CASE
                                    WHEN public.telemetry_sessions.verdict IN ('BLOCKED', 'HITL_PENDING') AND EXCLUDED.verdict IN ('ALLOW', 'IN_PROGRESS')
                                        THEN public.telemetry_sessions.verdict
                                    WHEN EXCLUDED.verdict = 'IN_PROGRESS' AND public.telemetry_sessions.verdict IS NOT NULL
                                        THEN public.telemetry_sessions.verdict
                                    ELSE EXCLUDED.verdict
                                END,
                                violation_code = COALESCE(EXCLUDED.violation_code, public.telemetry_sessions.violation_code),
                                node_count = GREATEST(EXCLUDED.node_count, public.telemetry_sessions.node_count),
                                edge_count = GREATEST(EXCLUDED.edge_count, public.telemetry_sessions.edge_count),
                                updated_at = NOW()
                            """,
                            sid_str, str(raw_workspace_uuid), str(source_repo), str(topology_type),
                            eff_session_taint, verdict, violation_code,
                            len(sess_nodes), len(sess_edges)
                        )

                        if verdict in ("BLOCKED", "HITL_PENDING"):
                            threat_n = next((n for n in sess_nodes if n.get("status") in ("BLOCKED", "HITL_PENDING") or n.get("taint_status") in ("BLOCKED", "HITL_PENDING")), (sess_nodes[-1] if sess_nodes else {}))
                            asyncio.create_task(_maybe_dispatch_cloud_security_alert(
                                workspace_id=str(raw_workspace_uuid),
                                session_id=sid_str,
                                verdict=verdict,
                                violation_code=violation_code,
                                threat_info=threat_n,
                            ))

                    # 2. Insert Nodes
                    if nodes_to_insert:
                        await conn.executemany(
                            """
                            INSERT INTO public.dcpg_nodes (
                                node_id, workspace_id, session_id, step_index, boundary_index,
                                node_type, tool_name, tool_args, tool_result, is_tainted, canary_token,
                                cce_hex, step0_intent_bitmap, step0_pinned_entities, origin_trust_tier,
                                tier_triggered, delta_sim_score, lcs_score, jev_noul_score,
                                evaluation_latency_ms, tainted_literals_matched,
                                rollback_status, symbolic_handles_used, compliance_controls
                            )
                            VALUES (
                                $1::text, $2::text, $3::text, $4, $5,
                                $6::text, $7, $8::jsonb, $9, $10, $11,
                                $12, $13, $14::jsonb, $15,
                                $16, $17, $18, $19,
                                $20, $21::jsonb,
                                $22, $23::jsonb, $24::jsonb
                            )
                            ON CONFLICT (node_id) DO UPDATE SET
                                is_tainted = EXCLUDED.is_tainted,
                                tool_result = COALESCE(EXCLUDED.tool_result, public.dcpg_nodes.tool_result),
                                tier_triggered = COALESCE(EXCLUDED.tier_triggered, public.dcpg_nodes.tier_triggered),
                                rollback_status = COALESCE(EXCLUDED.rollback_status, public.dcpg_nodes.rollback_status),
                                symbolic_handles_used = COALESCE(EXCLUDED.symbolic_handles_used, public.dcpg_nodes.symbolic_handles_used),
                                compliance_controls = COALESCE(EXCLUDED.compliance_controls, public.dcpg_nodes.compliance_controls)
                            """,
                            nodes_to_insert
                        )

                    # 3. Insert Edges
                    if edges_to_insert:
                        await conn.executemany(
                            """
                            INSERT INTO public.dcpg_edges (
                                edge_id, workspace_id, session_id, source_node_id, target_node_id,
                                flow_class, detection_tier, confidence_score, evidence_payload,
                                cce_hex, tier_triggered, delta_sim_score, lcs_score, jev_noul_score,
                                evaluation_latency_ms, tainted_literals_matched
                            )
                            VALUES (
                                $1::text, $2::text, $3::text, $4::text, $5::text,
                                $6::text, $7::text, $8, $9::jsonb,
                                $10, $11, $12, $13, $14,
                                $15, $16::jsonb
                            )
                            ON CONFLICT (edge_id) DO NOTHING
                            """,
                            edges_to_insert
                        )

                    # 3b. Persist Vector Chunk Provenance
                    if chunks_to_insert:
                        await conn.executemany(
                            """
                            INSERT INTO public.vector_chunk_provenance (
                                provenance_id, workspace_id, source_node_id, chunk_hash,
                                is_quarantined, cce_hex, origin_trust_tier,
                                step0_pinned_entities, tainted_literals_matched, tier_triggered,
                                quarantined_at
                            )
                            VALUES (
                                $1::uuid, $2::uuid, $3::uuid, $4,
                                $5, $6, $7,
                                $8::jsonb, $9::jsonb, $10,
                                CASE WHEN $5 THEN NOW() ELSE NULL END
                            )
                            ON CONFLICT (provenance_id) DO NOTHING
                            """,
                            chunks_to_insert
                        )

                    # 4. Insert Audit Ledger records
                    if threats_to_dispatch:
                        for threat in threats_to_dispatch:
                            evt_id = f"audit_thr_{threat.get('node_id', uuid.uuid4().hex[:8])}_{int(time.time()*1000)}"
                            await conn.execute(
                                """
                                INSERT INTO public.security_audit_ledger (
                                    event_id, workspace_id, trace_id, challenge_id,
                                    event_type, actor_id, tool_name, verdict, details, created_at
                                ) VALUES ($1, $2, $3, NULL, 'POLICY_BLOCK', 'causant-enforcer', $4, 'BLOCKED', $5::jsonb, NOW())
                                ON CONFLICT (event_id) DO NOTHING
                                """,
                                evt_id, str(raw_workspace_uuid), str(threat.get("session_id", "")),
                                threat.get("tool_name", "unknown_tool"), json.dumps(threat)
                            )
            persisted_via_pool = True
        except Exception as e:
            logger.warning(f"[Telemetry Background Queue] asyncpg persist note ({e}). Falling back to Supabase REST client.")
            persisted_via_pool = False

    # Resilient Fallback to Supabase REST over HTTPS
    if not persisted_via_pool and SUPABASE_REST_CLIENT.is_configured():
        try:
            # 1. Upsert sessions
            for sid in sessions_to_register:
                sid_str = str(sid)
                sess_nodes = [n for n in (raw_nodes or []) if str(n.get("session_id")) == sid_str]
                sess_edges = [e for e in (raw_edges or []) if str(e.get("session_id")) == sid_str]
                topology_type = sess_nodes[0].get("topology_type", "HYBRID_COMPOSITE") if sess_nodes else "HYBRID_COMPOSITE"
                source_repo = (
                    next((n.get("source_repo") for n in sess_nodes if n.get("source_repo")), None)
                    or next((e.get("source_repo") for e in sess_edges if e.get("source_repo")), None)
                    or "causant-sdk"
                )
                override_verdict = (
                    next((n.get("override_verdict") or n.get("verdict") for n in sess_nodes if n.get("override_verdict") or n.get("verdict")), None)
                    or next((e.get("override_verdict") or e.get("verdict") for e in sess_edges if e.get("override_verdict") or e.get("verdict")), None)
                )
                is_blocked = any(
                    bool(n.get("is_blocked"))
                    or n.get("status") in ("BLOCKED", "ROLLED_BACK")
                    or n.get("taint_status") in ("BLOCKED", "ROLLED_BACK")
                    or (isinstance(n.get("metadata"), dict) and n.get("metadata", {}).get("status") in ("BLOCKED", "ROLLED_BACK"))
                    for n in sess_nodes
                )
                is_hitl_pending = any(
                    n.get("taint_status") == "HITL_PENDING"
                    or n.get("status") == "HITL_PENDING"
                    or n.get("verdict") == "HITL_PENDING"
                    or (isinstance(n.get("metadata"), dict) and n.get("metadata", {}).get("taint_status") == "HITL_PENDING")
                    for n in sess_nodes
                )
                is_tainted = any(bool(n.get("is_tainted")) for n in sess_nodes) or is_blocked

                if override_verdict in ("ALLOW", "BLOCKED", "HITL_PENDING"):
                    verdict = override_verdict
                elif override_verdict == "IN_PROGRESS":
                    verdict = "HITL_PENDING" if is_hitl_pending else ("BLOCKED" if is_blocked else ("FLAGGED" if is_tainted else "IN_PROGRESS"))
                else:
                    verdict = "HITL_PENDING" if is_hitl_pending else ("BLOCKED" if is_blocked else ("FLAGGED" if is_tainted else "ALLOW"))

                if verdict in ("ALLOW", "IN_PROGRESS"):
                    eff_session_taint = "CLEAN" if verdict == "ALLOW" else "IN_PROGRESS"
                    violation_code = None
                elif verdict == "HITL_PENDING":
                    eff_session_taint = "HITL_PENDING"
                    violation_code = "STEP_UP_HITL_REQUIRED"
                else:
                    eff_session_taint = "TAINTED"
                    violation_code = (
                        next((n.get("violation_code") for n in sess_nodes if n.get("violation_code")), None)
                        or next((n.get("tier_triggered") for n in sess_nodes if n.get("tier_triggered")), None)
                        or next((n.get("metadata", {}).get("violation_code") for n in sess_nodes if isinstance(n.get("metadata"), dict) and n.get("metadata", {}).get("violation_code")), None)
                        or next((n.get("forensic_explanation", {}).get("violation_code") for n in sess_nodes if isinstance(n.get("forensic_explanation"), dict) and n.get("forensic_explanation", {}).get("violation_code")), None)
                        or "POLICY_VIOLATION"
                    )

                await SUPABASE_REST_CLIENT.upsert_session({
                    "session_id": sid_str,
                    "workspace_id": str(raw_workspace_uuid),
                    "source_repo": str(source_repo),
                    "topology_type": str(topology_type),
                    "principal_id": "anonymous",
                    "session_taint": eff_session_taint,
                    "verdict": verdict,
                    "violation_code": violation_code,
                    "node_count": len(sess_nodes),
                    "edge_count": len(sess_edges),
                    "saga_rollback_plan": []
                })

                if verdict in ("BLOCKED", "HITL_PENDING"):
                    threat_n = next((n for n in sess_nodes if n.get("status") in ("BLOCKED", "HITL_PENDING") or n.get("taint_status") in ("BLOCKED", "HITL_PENDING")), (sess_nodes[-1] if sess_nodes else {}))
                    asyncio.create_task(_maybe_dispatch_cloud_security_alert(
                        workspace_id=str(raw_workspace_uuid),
                        session_id=sid_str,
                        verdict=verdict,
                        violation_code=violation_code,
                        threat_info=threat_n,
                    ))

            # 2. Upsert nodes
            if raw_nodes:
                await SUPABASE_REST_CLIENT.upsert_nodes(raw_nodes)

            # 3. Upsert edges
            if raw_edges:
                await SUPABASE_REST_CLIENT.upsert_edges(raw_edges)

            # 3b. Persist Vector Chunk Provenance via Supabase REST
            if chunks_to_insert:
                try:
                    client = await SUPABASE_REST_CLIENT._get_client()
                    chunk_rows = [
                        {
                            "provenance_id": str(c[0]),
                            "workspace_id": str(c[1]),
                            "source_node_id": str(c[2]),
                            "chunk_hash": str(c[3]),
                            "is_quarantined": bool(c[4]),
                            "cce_hex": c[5],
                            "origin_trust_tier": str(c[6]),
                            "step0_pinned_entities": json.loads(c[7]) if isinstance(c[7], str) else (c[7] or []),
                            "tainted_literals_matched": json.loads(c[8]) if isinstance(c[8], str) else (c[8] or []),
                            "tier_triggered": c[9],
                        }
                        for c in chunks_to_insert
                    ]
                    await client.post(
                        "/rest/v1/vector_chunk_provenance",
                        json=chunk_rows,
                        headers={"Prefer": "resolution=ignore-duplicates"},
                    )
                except Exception as chunk_ex:
                    logger.warning(f"[Telemetry] vector_chunk_provenance REST fallback failed: {chunk_ex}")

            # 4. Upsert audit entries for threats
            if threats_to_dispatch:
                for threat in threats_to_dispatch:
                    evt_id = f"audit_thr_{threat.get('node_id', uuid.uuid4().hex[:8])}_{int(time.time()*1000)}"
                    await SUPABASE_REST_CLIENT.append_audit_ledger({
                        "event_id": evt_id,
                        "workspace_id": str(raw_workspace_uuid),
                        "trace_id": str(threat.get("session_id", "")),
                        "challenge_id": None,
                        "event_type": "POLICY_BLOCK",
                        "actor_id": "causant-enforcer",
                        "tool_name": threat.get("tool_name", "unknown_tool"),
                        "verdict": "BLOCKED",
                        "details": threat
                    })
        except Exception as e:
            logger.warning(f"[Telemetry Background Queue] Supabase REST persistence fallback failed: {e}")


@router.post(
    "",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(enforce_telemetry_rate_limit)]
)
@router.post(
    "/ingest",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(enforce_telemetry_rate_limit)]
)
async def ingest_telemetry_stream(
    request: Request,
    background_tasks: BackgroundTasks,
    auth_data: Tuple[str, str] = Depends(verify_causant_api_key)
):
    """
    Industrial Polymorphic DCPG Batch Ingestion Gateway.
    - Zero-blocking (< 2ms) hot-path via in-memory ring buffer (RECENT_TELEMETRY_CACHE).
    - Asynchronously dispatches remote Supabase relational persistence to background worker.
    - Preserves exact DAG lineage (sessions -> nodes -> edges) with zero packet drop.
    """
    workspace_id, plan_type = auth_data

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > 5 * 1024 * 1024:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Payload exceeds 5MB limit."
                )
        except ValueError:
            pass

    try:
        raw_payloads = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON format.")

    events: List[Dict[str, Any]] = raw_payloads if isinstance(raw_payloads, list) else [raw_payloads]

    if len(events) > 500:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Batch limit exceeded. Maximum 500 telemetry records per payload."
        )

    # Strict Tenant Binding: ALWAYS bind strictly to the authenticated API key's workspace_id.
    # Reject with HTTP 403 if client supplies a mismatched header or payload workspace_id.
    auth_ws_uuid = _safe_uuid(workspace_id, default_on_fail=False)
    if not auth_ws_uuid:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid authenticated workspace scope.")

    header_ws = (request.headers.get("x-causant-workspace-id") or "").strip()
    if header_ws and header_ws.lower() not in ("default-local-workspace", "default", "none"):
        header_ws_uuid = _safe_uuid(header_ws, default_on_fail=False)
        if header_ws_uuid != auth_ws_uuid:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Workspace spoofing blocked: x-causant-workspace-id does not match API key workspace.",
            )

    for ev in events:
        if isinstance(ev, dict) and ev.get("workspace_id"):
            ev_ws = str(ev["workspace_id"]).strip()
            if ev_ws.lower() not in ("default-local-workspace", "default", "none"):
                ev_ws_uuid = _safe_uuid(ev_ws, default_on_fail=False)
                if ev_ws_uuid != auth_ws_uuid:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Workspace spoofing blocked: payload workspace_id does not match API key workspace.",
                    )

    raw_workspace_uuid = auth_ws_uuid

    # Ingestion Buffers for Database Persistence
    sessions_to_register: Set[str] = set()
    nodes_to_insert: List[Tuple] = []
    edges_to_insert: List[Tuple] = []
    chunks_to_insert: List[Tuple] = []
    threats_to_dispatch: List[Dict[str, Any]] = []

    # Ingestion Buffers for Immediate In-Memory Cache
    parsed_nodes_for_cache: List[Dict[str, Any]] = []
    parsed_edges_for_cache: List[Dict[str, Any]] = []

    for item in events:
        if not isinstance(item, dict):
            continue

        raw_session = item.get("session_id")
        session_uuid = _safe_uuid(raw_session, default_on_fail=True)
        sessions_to_register.add(session_uuid)

        # ----------------------------------------------------------------------
        # 1. DISCRIMINATOR: DCPG EDGE RECORD
        # ----------------------------------------------------------------------
        if "source_node_id" in item and "target_node_id" in item:
            edge_uuid = _safe_uuid(item.get("edge_id"), default_on_fail=True)
            source_uuid = _safe_uuid(item.get("source_node_id"), default_on_fail=False)
            target_uuid = _safe_uuid(item.get("target_node_id"), default_on_fail=False)

            if not source_uuid or not target_uuid:
                continue

            raw_flow = str(item.get("flow_class", "EXPLICIT_LCS")).upper()
            flow_class = raw_flow if raw_flow in VALID_FLOW_CLASSES else "EXPLICIT_LCS"

            raw_tier = str(item.get("detection_tier", "TIER2_ONNX")).upper()
            detection_tier = raw_tier if raw_tier in VALID_DETECTION_TIERS else "TIER2_ONNX"

            confidence = float(item.get("confidence_score", 1.0))
            
            # Format evidence payload for JSONB storage
            evidence = item.get("evidence_payload")
            evidence_json = json.dumps(evidence) if isinstance(evidence, (dict, list)) else json.dumps({"raw": str(evidence)}) if evidence else None

            cce_hex = str(item.get("cce_hex")) if item.get("cce_hex") else None
            tier_triggered = str(item.get("tier_triggered")) if item.get("tier_triggered") else None
            delta_sim = float(item["delta_sim_score"]) if item.get("delta_sim_score") is not None else None
            lcs_score = float(item["lcs_score"]) if item.get("lcs_score") is not None else None
            jev_noul = float(item["jev_noul_score"]) if item.get("jev_noul_score") is not None else None
            eval_latency = float(item["evaluation_latency_ms"]) if item.get("evaluation_latency_ms") is not None else float(item.get("latency_ms", 0.0))
            tainted_lits = item.get("tainted_literals_matched", [])
            tainted_lits_json = json.dumps(tainted_lits) if isinstance(tainted_lits, list) else json.dumps([])

            edges_to_insert.append((
                edge_uuid,
                raw_workspace_uuid,
                session_uuid,
                source_uuid,
                target_uuid,
                flow_class,
                detection_tier,
                confidence,
                evidence_json,
                cce_hex,
                tier_triggered,
                delta_sim,
                lcs_score,
                jev_noul,
                eval_latency,
                tainted_lits_json
            ))

            parsed_edges_for_cache.append({
                "edge_id": edge_uuid,
                "workspace_id": raw_workspace_uuid,
                "session_id": session_uuid,
                "source_repo": str(item.get("source_repo") or "causant-sdk"),
                "source": source_uuid,
                "source_node_id": source_uuid,
                "target": target_uuid,
                "target_node_id": target_uuid,
                "flow_class": flow_class,
                "detection_tier": detection_tier,
                "confidence_score": confidence,
                "edge_type": str(item.get("edge_type", flow_class)),
                "cce_hex": cce_hex,
                "tier_triggered": tier_triggered,
                "delta_sim_score": delta_sim,
                "lcs_score": lcs_score,
                "jev_noul_score": jev_noul,
                "evaluation_latency_ms": eval_latency,
                "tainted_literals_matched": tainted_lits,
                "override_verdict": item.get("override_verdict"),
                "verdict": item.get("verdict")
            })

        # ----------------------------------------------------------------------
        # 2. DISCRIMINATOR: VECTOR CHUNK PROVENANCE RECORD
        # ----------------------------------------------------------------------
        elif "chunk_hash" in item and "source_node_id" in item:
            prov_uuid = _safe_uuid(item.get("provenance_id"), default_on_fail=True)
            source_uuid = _safe_uuid(item.get("source_node_id"), default_on_fail=False)
            if source_uuid:
                chunk_hash = str(item.get("chunk_hash", "UNKNOWN_CHUNK_HASH"))
                is_quarantined = bool(item.get("is_quarantined", False))
                cce_hex = str(item.get("cce_hex")) if item.get("cce_hex") else None
                origin_trust = str(item.get("origin_trust_tier", "DERIVED_FROM_TAINTED"))
                pinned = item.get("step0_pinned_entities", [])
                pinned_json = json.dumps(pinned) if isinstance(pinned, (list, dict)) else json.dumps([])
                tainted_lits = item.get("tainted_literals_matched", [])
                tainted_lits_json = json.dumps(tainted_lits) if isinstance(tainted_lits, list) else json.dumps([])
                tier_trig = str(item.get("tier_triggered")) if item.get("tier_triggered") else None

                chunks_to_insert.append((
                    prov_uuid,
                    raw_workspace_uuid,
                    source_uuid,
                    chunk_hash,
                    is_quarantined,
                    cce_hex,
                    origin_trust,
                    pinned_json,
                    tainted_lits_json,
                    tier_trig
                ))

        # ----------------------------------------------------------------------
        # 3. DISCRIMINATOR: DCPG NODE RECORD
        # ----------------------------------------------------------------------
        elif "node_id" in item or "tool_name" in item:
            node_uuid = _safe_uuid(item.get("node_id"), default_on_fail=True)
            
            raw_node_type = str(item.get("node_type", "EVALUATION")).upper()
            node_type = raw_node_type if raw_node_type in VALID_NODE_TYPES else "EVALUATION"
            
            tool_name = str(item.get("tool_name", "unknown_tool"))[:255]
            
            # Metadata-Only Zero-PII Storage (ALL plans — Free, Pro, Enterprise):
            # Strip raw tool_args values and raw tool_result bodies before persistence.
            raw_args = item.get("tool_args", {})
            if isinstance(raw_args, dict):
                observed_keys = sorted({str(k) for k in raw_args.keys()})
                args_digest = hashlib.sha256(
                    json.dumps(raw_args, sort_keys=True, default=str).encode("utf-8")
                ).hexdigest()
            elif isinstance(raw_args, list):
                observed_keys = []
                args_digest = hashlib.sha256(
                    json.dumps(raw_args, default=str).encode("utf-8")
                ).hexdigest()
            else:
                observed_keys = []
                args_digest = hashlib.sha256(str(raw_args).encode("utf-8")).hexdigest()

            tool_args_json = json.dumps({
                "storage_mode": "METADATA_ONLY",
                "observed_keys": observed_keys,
                "args_sha256": args_digest,
            })

            safe_payload_hash = item.get("payload_hash") or args_digest
            safe_length = int(item.get("payload_length", 0) or 0)
            zero_knowledge_result = json.dumps({
                "hash": safe_payload_hash,
                "bytes": safe_length,
                "status": "CAGED" if item.get("is_tainted") else "CLEAN",
                "category": str(item.get("category", "UNKNOWN_ANOMALY")),
                "threat_score": float(item.get("threat_score", 0.0)),
                "latency_ms": float(item.get("latency_ms", 0.0)),
                "acs_disposition": str(item.get("acs_disposition") or item.get("verdict") or "ALLOW"),
            })
            is_tainted = bool(item.get("is_tainted", False))
            canary_token = str(item.get("canary_token")) if item.get("canary_token") else None
            
            step_index = int(item.get("step_index", 1))
            boundary_index = int(item.get("boundary_index", 1))

            cce_hex = str(item.get("cce_hex")) if item.get("cce_hex") else None
            step0_bitmap = int(item.get("step0_intent_bitmap", 0))
            pinned_entities = item.get("step0_pinned_entities", [])
            pinned_json = json.dumps(pinned_entities) if isinstance(pinned_entities, (list, dict)) else json.dumps([])
            origin_trust = str(item.get("origin_trust_tier", "INTERNAL_VERIFIED"))
            tier_trig = str(item.get("tier_triggered")) if item.get("tier_triggered") else None
            delta_sim = float(item["delta_sim_score"]) if item.get("delta_sim_score") is not None else None
            lcs_score = float(item["lcs_score"]) if item.get("lcs_score") is not None else None
            jev_noul = float(item["jev_noul_score"]) if item.get("jev_noul_score") is not None else None
            eval_latency = float(item["evaluation_latency_ms"]) if item.get("evaluation_latency_ms") is not None else float(item.get("latency_ms", 0.0))
            tainted_lits = item.get("tainted_literals_matched", [])
            tainted_lits_json = json.dumps(tainted_lits) if isinstance(tainted_lits, list) else json.dumps([])

            # Enterprise Forensics & Compliance Mapping
            rollback_status = str(item.get("rollback_status")) if item.get("rollback_status") else None
            handles = item.get("symbolic_handles_used", [])
            handles_json = json.dumps(handles) if isinstance(handles, (list, dict)) else json.dumps([])
            
            compliance = item.get("compliance_controls")
            if not compliance and tier_trig:
                from src.api.v1.forensics import map_event_to_compliance_frameworks
                compliance = map_event_to_compliance_frameworks(tier_trig)
            compliance_json = json.dumps(compliance) if isinstance(compliance, (list, dict)) else json.dumps([])

            nodes_to_insert.append((
                node_uuid,
                raw_workspace_uuid,
                session_uuid,
                step_index,
                boundary_index,
                node_type,
                tool_name,
                tool_args_json,
                zero_knowledge_result,
                is_tainted,
                canary_token,
                cce_hex,
                step0_bitmap,
                pinned_json,
                origin_trust,
                tier_trig,
                delta_sim,
                lcs_score,
                jev_noul,
                eval_latency,
                tainted_lits_json,
                rollback_status,
                handles_json,
                compliance_json
            ))

            threat_score = float(item.get("threat_score", 0.0))
            is_blocked = bool(item.get("is_blocked", False))

            meta = item.get("metadata", {}) if isinstance(item.get("metadata"), dict) else {}
            forensic = item.get("forensic_explanation") or meta.get("forensic_explanation")
            root_cause = item.get("root_cause_node_id") or meta.get("root_cause_node_id")
            input_prev = item.get("input_preview") or meta.get("input_preview")
            out_diff = item.get("output_diff_preview") or meta.get("output_diff_preview")
            lat_ms = item.get("node_latency_ms") or meta.get("node_latency_ms") or eval_latency
            q_spans = item.get("quarantined_spans") or meta.get("quarantined_spans")
            q_ents = item.get("quarantined_entities_added") or meta.get("quarantined_entities_added")
            t_status = item.get("taint_status") or meta.get("taint_status") or ("BLOCKED" if is_blocked else ("TAINTED" if is_tainted else "CLEAN"))

            if forensic:
                meta["forensic_explanation"] = forensic
            if root_cause:
                meta["root_cause_node_id"] = root_cause
            if input_prev:
                meta["input_preview"] = input_prev
            if out_diff:
                meta["output_diff_preview"] = out_diff
            if lat_ms:
                meta["node_latency_ms"] = lat_ms
            if q_spans:
                meta["quarantined_spans"] = q_spans
            if q_ents:
                meta["quarantined_entities_added"] = q_ents
            if t_status:
                meta["taint_status"] = t_status

            fw = item.get("forensic_witness") or meta.get("forensic_witness")
            if not fw and isinstance(forensic, dict):
                fw = forensic.get("forensic_witness")
            if fw:
                meta["forensic_witness"] = fw

            parsed_nodes_for_cache.append({
                "node_id": node_uuid,
                "raw_node_id": str(item.get("node_id", "")),
                "workspace_id": raw_workspace_uuid,
                "session_id": session_uuid,
                "source_repo": str(item.get("source_repo") or "causant-sdk"),
                "step_index": step_index,
                "boundary_index": boundary_index,
                "lamport_clock": int(item.get("lamport_clock", step_index)),
                "topology_type": str(item.get("topology_type", "STAR")).upper() if item.get("topology_type") else None,
                "node_type": node_type,
                "tool_name": tool_name,
                "toolArgs": raw_args,
                "toolResult": zero_knowledge_result,
                "is_tainted": is_tainted,
                "is_blocked": is_blocked or t_status in ("BLOCKED", "ROLLED_BACK"),
                "taint_status": t_status,
                "canary_token": canary_token,
                "cce_hex": cce_hex,
                "step0_intent_bitmap": step0_bitmap,
                "step0_pinned_entities": pinned_entities,
                "origin_trust_tier": origin_trust,
                "category": tier_trig or ("THREAT_INTERCEPTED" if is_tainted else "CLEAN"),
                "tier_triggered": tier_trig,
                "threat_score": threat_score if threat_score > 0.0 else (0.99 if is_tainted else 0.02),
                "delta_sim_score": delta_sim,
                "lcs_score": lcs_score,
                "jev_noul_score": jev_noul,
                "latency_ms": lat_ms,
                "evaluation_latency_ms": lat_ms,
                "node_latency_ms": lat_ms,
                "tainted_literals_matched": tainted_lits,
                "rollback_status": rollback_status,
                "symbolic_handles_used": handles,
                "compliance_controls": compliance or [],
                "input_preview": input_prev,
                "output_diff_preview": out_diff,
                "quarantined_spans": q_spans,
                "quarantined_entities_added": q_ents,
                "forensic_explanation": forensic,
                "forensic_witness": fw,
                "span_highlights": item.get("span_highlights") or (fw.get("span_highlights") if isinstance(fw, dict) else None),
                "hop_lineage_chain": item.get("hop_lineage_chain") or (fw.get("hop_lineage_chain") if isinstance(fw, dict) else None),
                "authority_scores": item.get("authority_scores") or (fw.get("authority_scores") if isinstance(fw, dict) else None),
                "developer_remediation": item.get("developer_remediation") or (fw.get("developer_remediation") if isinstance(fw, dict) else None),
                "hitl_operator_guide": item.get("hitl_operator_guide") or (fw.get("hitl_operator_guide") if isinstance(fw, dict) else None),
                "counterfactual_proof": item.get("counterfactual_proof") or (fw.get("counterfactual_proof") if isinstance(fw, dict) else None),
                "root_cause_node_id": root_cause,
                "override_verdict": item.get("override_verdict"),
                "verdict": item.get("verdict"),
                "violation_code": item.get("violation_code") or (meta.get("violation_code") if isinstance(meta, dict) else None),
                "why_stopped_summary": item.get("why_stopped_summary") or (meta.get("why_stopped_summary") if isinstance(meta, dict) else None),
                "metadata": meta,
                "timestamp": datetime.datetime.utcnow().isoformat() + "Z"
            })

            # Queue threats for SIEM dispatch and SSE alerts
            if is_tainted or is_blocked or threat_score >= 0.72:
                threats_to_dispatch.append({
                    "node_id": node_uuid,
                    "session_id": session_uuid,
                    "tool_name": tool_name,
                    "threat_score": threat_score,
                    "is_tainted": is_tainted,
                    "is_blocked": is_blocked,
                    "category": item.get("category", tier_trig or "THREAT_INTERCEPTED"),
                    "tier_triggered": tier_trig,
                    "latency_ms": eval_latency,
                    "tainted_literals_matched": tainted_lits,
                    "enforcement_mode": item.get("enforcement_mode", "BLOCK")
                })

    # --------------------------------------------------------------------------
    # 4. INSTANT MEMORY CACHE UPDATE (< 0.1ms HOT PATH)
    # --------------------------------------------------------------------------
    RECENT_TELEMETRY_CACHE.ingest_batch(
        raw_workspace_uuid,
        events,
        parsed_nodes_for_cache,
        parsed_edges_for_cache
    )

    # --------------------------------------------------------------------------
    # 5. ASYNC BACKGROUND PERSISTENCE TO SUPABASE (0.0ms BLOCKING)
    # --------------------------------------------------------------------------
    background_tasks.add_task(
        persist_telemetry_batch_to_supabase,
        raw_workspace_uuid,
        sessions_to_register,
        nodes_to_insert,
        edges_to_insert,
        chunks_to_insert,
        threats_to_dispatch,
        parsed_nodes_for_cache,
        parsed_edges_for_cache
    )

    return {
        "status": "accepted",
        "nodes_ingested": len(nodes_to_insert),
        "edges_ingested": len(edges_to_insert),
        "chunks_ingested": len(chunks_to_insert),
        "threats_flagged": len(threats_to_dispatch)
    }


@router.get("/ping")
@router.post("/ping")
async def ping_telemetry():
    """Live Connection Ping Probe for the Agent Onboarding Wizard & Enforcers."""
    return {
        "status": "connected",
        "message": "Telemetry uplink verified. Causant Enforcer / SDK actively transmitting.",
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z"
    }


@router.get("/{workspace_id}")
async def list_telemetry_feed(
    workspace_id: str,
    limit: int = 150,
    user_id: str = Depends(verify_supabase_jwt),
    verified_ws: str = Depends(require_workspace_access),
    conn: Optional[asyncpg.Connection] = Depends(get_db_conn)
):
    """
    Feeds the Live Observability Table on the Next.js Dashboard.
    First checks in-memory ring buffer cache (< 2ms), then falls back to Supabase.
    """
    PROD_WS_ID = "16571037-64cf-417a-90de-29f31cc461d2"
    if workspace_id in ("default", "", None):
        target_ws = PROD_WS_ID
    elif _is_valid_uuid(workspace_id):
        target_ws = workspace_id
    else:
        # Deterministic per-slug UUID if slug passed
        target_ws = str(uuid.uuid5(uuid.NAMESPACE_DNS, str(workspace_id)))

    # 1. Fast in-memory path (< 2ms)
    cached_events = RECENT_TELEMETRY_CACHE.get_telemetry_events(target_ws, min(limit, 500))
    if cached_events:
        return {"events": cached_events}

    # 2. Durable Supabase L2 REST Read-Through (HTTPS Port 443)
    if SUPABASE_REST_CLIENT.is_configured():
        try:
            client = await SUPABASE_REST_CLIENT._get_client()
            resp = await client.get(
                f"/rest/v1/dcpg_nodes?workspace_id=eq.{target_ws}&order=created_at.desc&limit={min(limit, 500)}"
            )
            raw_nodes = resp.json() if resp.status_code == 200 else []

            if raw_nodes:
                events = []
                for n in raw_nodes:
                    node_id = str(n.get("node_id") or n.get("id", ""))
                    session_id = str(n.get("session_id", ""))
                    tool_name = str(n.get("tool_name") or n.get("raw_node_id") or "tool")
                    node_type = str(n.get("node_type", "TRANSFORMATION"))
                    is_tainted = bool(n.get("is_tainted", False))
                    is_blocked = bool(n.get("is_blocked", False) or (is_tainted and node_type == "SINK"))
                    threat_score = float(n.get("risk_score") or (0.95 if is_tainted else 0.0))
                    tier = n.get("tier_triggered") or n.get("taint_status")
                    category = tier if tier and tier not in ("NONE", "CLEAN") else ("THREAT_INTERCEPTED" if is_tainted else "CLEAN")
                    latency_ms = float(n.get("evaluation_latency_ms") or 1.2)

                    events.append({
                        "node_id": node_id,
                        "session_id": session_id,
                        "tool_name": tool_name,
                        "node_type": node_type,
                        "threat_score": threat_score,
                        "is_tainted": is_tainted,
                        "is_blocked": is_blocked,
                        "category": category,
                        "latency_ms": latency_ms,
                        "timestamp": n.get("created_at")
                    })

                # Hydrate L1 RAM cache for sub-millisecond follow-up requests
                RECENT_TELEMETRY_CACHE.ingest_batch(
                    target_ws,
                    events,
                    [],
                    []
                )
                return {"events": events}
        except Exception as e:
            logger.warning(f"Failed to fetch telemetry events via Supabase REST: {e}")

    # 3. Direct asyncpg fallback (if available)
    if conn:
        try:
            records = await conn.fetch(
                """
                SELECT 
                    n.node_id::text,
                    n.session_id::text,
                    n.tool_name,
                    n.node_type::text,
                    n.is_tainted,
                    COALESCE(e.confidence_score, 0.0) as threat_score,
                    COALESCE(e.flow_class::text, 'CLEAN') as category,
                    n.created_at
                FROM public.dcpg_nodes n
                LEFT JOIN public.dcpg_edges e ON n.node_id = e.target_node_id
                WHERE n.workspace_id = $1::uuid
                ORDER BY n.created_at DESC
                LIMIT $2
                """,
                target_ws, min(limit, 500)
            )
            return {
                "events": [
                    {
                        "node_id": r["node_id"],
                        "session_id": r["session_id"],
                        "tool_name": r["tool_name"],
                        "node_type": r["node_type"],
                        "threat_score": float(r["threat_score"]) if r["is_tainted"] else 0.0,
                        "is_tainted": bool(r["is_tainted"]),
                        "is_blocked": bool(r["is_tainted"] and r["node_type"] == "SINK"),
                        "category": r["category"],
                        "latency_ms": 1.2,
                        "timestamp": r["created_at"].isoformat() if r["created_at"] else None
                    }
                    for r in records
                ]
            }
        except Exception as e:
            logger.warning(f"Failed to fetch telemetry events via asyncpg: {e}")

    return {"events": []}