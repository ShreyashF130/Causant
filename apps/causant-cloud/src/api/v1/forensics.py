# apps/causant-cloud/src/api/v1/forensics.py

from fastapi import APIRouter, Depends, HTTPException, status
import asyncpg
from src.core.database import get_db_conn
from src.core.security import require_workspace_access
import json
router = APIRouter(prefix="/forensics", tags=["Forensics & Provenance"])

async def build_true_provenance_graph(conn: asyncpg.Connection, workspace_id: str, session_id: str):
    """
    Constructs the topological DCPG DAG. Safely unpacks dynamic metadata 
    to provide the UI with true threat signatures and payloads.
    """
    node_records = await conn.fetch(
        """
        SELECT 
            node_id, 
            node_type::text, 
            tool_name, 
            tool_args::text,  -- THE FIX: Fetch the actual intercepted payload
            is_tainted, 
            tool_result,
            created_at
        FROM public.dcpg_nodes
        WHERE workspace_id = $1::uuid AND session_id = $2::uuid
        ORDER BY created_at ASC
        """,
        workspace_id, session_id
    )

    if not node_records:
        return {"session_id": session_id, "nodes": [], "edges": []}

    node_ids = [r["node_id"] for r in node_records]

    edge_records = await conn.fetch(
        """
        SELECT edge_id, source_node_id, target_node_id, flow_class, confidence_score
        FROM public.dcpg_edges
        WHERE source_node_id = ANY($1::uuid[]) OR target_node_id = ANY($1::uuid[])
        """,
        node_ids
    )

    nodes = []
    for r in node_records:
        # THE FIX: Unpack the real data sent by the SDK
        try:
            meta = json.loads(r["tool_result"]) if r["tool_result"] else {}
            category = meta.get("category", "DIFT_INTERCEPT")
            threat_score = float(meta.get("threat_score", 0.99 if r["is_tainted"] else 0.0))
            latency = float(meta.get("latency_ms", 1.5))
        except Exception:
            category = "DIFT_INTERCEPT"
            threat_score = 0.99 if r["is_tainted"] else 0.0
            latency = 1.5

        nodes.append({
            "node_id": str(r["node_id"]),
            "node_type": r["node_type"],
            "tool_name": r["tool_name"],
            "threat_score": threat_score,
            "is_tainted": bool(r["is_tainted"]),
            "is_blocked": bool(r["is_tainted"] and r["node_type"] == "SINK"),
            "category": category,
            "latency_ms": latency,
            "timestamp": r["created_at"].isoformat(),
            "toolArgs": r["tool_args"],      # Passed to UI for Intercepted Payload Box
            "toolResult": r["tool_result"]   # Passed to UI for Sanitized Cage Box
        })

    edges = [
        {
            "edge_id": str(e["edge_id"]),
            "source": str(e["source_node_id"]),
            "target": str(e["target_node_id"]),
            "flow_class": str(e["flow_class"]),
            "confidence_score": float(e["confidence_score"])
        }
        for e in edge_records
    ]

    return {"session_id": session_id, "nodes": nodes, "edges": edges}

@router.get("/{workspace_id}/threat-graph/latest")
async def get_latest_threat_graph(
    workspace_id: str,
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    latest_session = await conn.fetchval(
        """
        SELECT session_id::text 
        FROM public.dcpg_nodes 
        WHERE workspace_id = $1::uuid
        ORDER BY is_tainted DESC, created_at DESC 
        LIMIT 1
        """,
        verified_ws
    )
    if not latest_session:
        return {"session_id": None, "nodes": [], "edges": []}

    return await build_true_provenance_graph(conn, verified_ws, latest_session)

@router.get("/{workspace_id}/threat-graph/{session_id}")
async def get_session_threat_graph(
    workspace_id: str,
    session_id: str,
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    return await build_true_provenance_graph(conn, verified_ws, session_id)