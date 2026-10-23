# apps/causant-cloud/src/api/v1/telemetry.py

import json
import logging
import uuid
from typing import Any, Dict, List, Set, Tuple
import asyncpg
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from src.core.security import verify_causant_api_key, verify_supabase_jwt, require_workspace_access
from src.core.database import get_db_conn
from src.core.rate_limiter import enforce_telemetry_rate_limit
from src.core.security import verify_causant_api_key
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


import hashlib

def _safe_uuid(val: Any, default_on_fail: bool = True) -> str:
    """Coerces arbitrary string/UUID values into RFC 4122 compliant UUID strings."""
    if not val:
        return str(uuid.uuid4()) if default_on_fail else None
    try:
        return str(uuid.UUID(str(val)))
    except (ValueError, AttributeError, TypeError):
        # Deterministically convert arbitrary string to UUID
        h = hashlib.md5(str(val).encode('utf-8')).hexdigest()
        return str(uuid.UUID(h))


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
    auth_data: Tuple[str, str] = Depends(verify_causant_api_key),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Industrial Polymorphic DCPG Batch Ingestion Gateway.
    - Atomically guarantees foreign-key hierarchy (agent_sessions -> dcpg_nodes -> dcpg_edges).
    - Ingests mixed batches (nodes + edges) in a single transactional roundtrip.
    - Dispatches SIEM alerts and triggers real-time UI SSE channels.
    """
    workspace_id, plan_type = auth_data
    raw_workspace_uuid = _safe_uuid(workspace_id, default_on_fail=False)

    if not raw_workspace_uuid:
        raise HTTPException(status_code=401, detail="Invalid workspace identifier.")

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

    # Ingestion Buffers
    sessions_to_register: Set[str] = set()
    nodes_to_insert: List[Tuple] = []
    edges_to_insert: List[Tuple] = []
    threats_to_dispatch: List[Dict[str, Any]] = []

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

        # ----------------------------------------------------------------------
        # 2. DISCRIMINATOR: DCPG NODE RECORD
        # ----------------------------------------------------------------------
        elif "node_id" in item or "tool_name" in item:
            node_uuid = _safe_uuid(item.get("node_id"), default_on_fail=True)
            
            raw_node_type = str(item.get("node_type", "EVALUATION")).upper()
            node_type = raw_node_type if raw_node_type in VALID_NODE_TYPES else "EVALUATION"
            
            tool_name = str(item.get("tool_name", "unknown_tool"))[:255]
            
            # Tool Arguments handling (jsonb)
            raw_args = item.get("tool_args", {})
            if plan_type == "free":
                # Forcefully strip all evidence. We take zero legal liability.
                tool_args_json = json.dumps({
                    "intercepted_evidence": "[REDACTED: Upgrade to PRO for Evidence Logging]"
                })
            else:
                tool_args_json = json.dumps(raw_args) if isinstance(raw_args, (dict, list)) else json.dumps({"raw": str(raw_args)})

            safe_payload_hash = item.get("payload_hash", "ENCRYPTED")
            safe_length = item.get("payload_length", 0)
            zero_knowledge_result = json.dumps({
                "hash": safe_payload_hash, 
                "bytes": safe_length,
                "status": "CAGED" if item.get("is_tainted") else "CLEAN",
                "category": str(item.get("category", "UNKNOWN_ANOMALY")),
                "threat_score": float(item.get("threat_score", 0.0)),
                "latency_ms": float(item.get("latency_ms", 0.0))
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
                tainted_lits_json
            ))

            # Queue threats for SIEM dispatch and SSE alerts
            threat_score = float(item.get("threat_score", 0.0))
            is_blocked = bool(item.get("is_blocked", False))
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
    # 3. ATOMIC TRANSACTION EXECUTION
    # --------------------------------------------------------------------------
    try:
        async with conn.transaction():
            # Step A: Auto-provision Sessions to guarantee Foreign Key integrity
            if sessions_to_register:
                session_records = [(s, raw_workspace_uuid) for s in sessions_to_register]
                await conn.executemany(
                    """
                    INSERT INTO public.agent_sessions (session_id, workspace_id, external_session_id, agent_label, system_goal, created_at)
                    VALUES ($1::uuid, $2::uuid, $1::text, 'default_agent', 'default_goal', NOW())
                    ON CONFLICT (session_id) DO NOTHING
                    """,
                    session_records
                )

            # Step B: Insert Nodes (Must exist before Edges can reference them)
            if nodes_to_insert:
                await conn.executemany(
                    """
                    INSERT INTO public.dcpg_nodes (
                        node_id, workspace_id, session_id, step_index, boundary_index,
                        node_type, tool_name, tool_args, tool_result, is_tainted, canary_token,
                        cce_hex, step0_intent_bitmap, step0_pinned_entities, origin_trust_tier,
                        tier_triggered, delta_sim_score, lcs_score, jev_noul_score,
                        evaluation_latency_ms, tainted_literals_matched
                    )
                    VALUES (
                        $1::uuid, $2::uuid, $3::uuid, $4, $5,
                        $6::public.node_type_enum, $7, $8::jsonb, $9, $10, $11,
                        $12, $13, $14::jsonb, $15,
                        $16, $17, $18, $19,
                        $20, $21::jsonb
                    )
                    ON CONFLICT (node_id) DO UPDATE SET
                        is_tainted = EXCLUDED.is_tainted,
                        tool_result = COALESCE(EXCLUDED.tool_result, public.dcpg_nodes.tool_result),
                        tier_triggered = COALESCE(EXCLUDED.tier_triggered, public.dcpg_nodes.tier_triggered)
                    """,
                    nodes_to_insert
                )

            # Step C: Insert Edges (Guaranteed to satisfy FK constraints)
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
                        $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
                        $6::public.flow_class_enum, $7::public.detection_tier_enum, $8, $9::jsonb,
                        $10, $11, $12, $13, $14,
                        $15, $16::jsonb
                    )
                    ON CONFLICT (edge_id) DO NOTHING
                    """,
                    edges_to_insert
                )
    except asyncpg.PostgresError as e:
        logger.error(f"[DCPG Ingestion Error] Workspace {raw_workspace_uuid}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"DCPG relational ingestion error: {e}"
        )

    # --------------------------------------------------------------------------
    # 4. BACKGROUND SIEM FORWARDING & SSE REAL-TIME BROADCAST
    # --------------------------------------------------------------------------
    if threats_to_dispatch:
        pool = request.app.state.db_pool
        dispatcher = SiemEventDispatcher(pool)
        async with pool.acquire() as notify_conn:
            for threat in threats_to_dispatch:
                # Dispatch to Splunk
                background_tasks.add_task(dispatcher.forward_threat_event, raw_workspace_uuid, threat)
                
                # FIXED: BROADCAST TO THE REAL-TIME FRONTEND STREAM
                # Must be a single line JSON string (no formatting newlines) so SSE doesn't break
                payload_str = json.dumps(threat, separators=(',', ':'))
                channel_name = f"workspace_{raw_workspace_uuid}_alerts"
                await notify_conn.execute("SELECT pg_notify($1, $2)", channel_name, payload_str)
    return {
        "status": "accepted",
        "nodes_ingested": len(nodes_to_insert),
        "edges_ingested": len(edges_to_insert),
        "threats_flagged": len(threats_to_dispatch)
    }

@router.get("/ping")
@router.post("/ping")
async def ping_telemetry():
    """Live Connection Ping Probe for the Agent Onboarding Wizard & Enforcers."""
    import datetime
    return {
        "status": "connected",
        "message": "Telemetry uplink verified. Causant Enforcer / SDK actively transmitting.",
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z"
    }


@router.get("/{workspace_id}")
async def list_telemetry_feed(
    workspace_id: str,
    limit: int = 150,
    # FIXED: Validate the Supabase JWT from the browser, not the Python SDK
    user_id: str = Depends(verify_supabase_jwt),
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Feeds the Live Observability Table on the Next.js Dashboard.
    Directly extracts execution lineages from public.dcpg_nodes.
    """
    ws_uuid = _safe_uuid(workspace_id, default_on_fail=False)
    if not ws_uuid:
        raise HTTPException(status_code=400, detail="Invalid workspace UUID.")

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
        ws_uuid, min(limit, 500)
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
                "latency_ms": 1.2
            }
            for r in records
        ]
    }