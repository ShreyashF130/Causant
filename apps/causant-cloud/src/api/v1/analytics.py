import json
import asyncio
import asyncpg
from typing import AsyncGenerator
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.responses import StreamingResponse

from src.core.security import require_workspace_access, verify_supabase_jwt
from src.core.database import get_db_conn

router = APIRouter(prefix="/analytics", tags=["Dashboard Analytics"])

@router.get("/{workspace_id}/summary")
async def get_analytics_summary(
    workspace_id: str,
    user_id: str = Depends(verify_supabase_jwt),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    # RBAC Check (Keep this)
    has_access = await conn.fetchval(
        """
        SELECT 1 FROM workspaces w
        JOIN organization_members om ON w.org_id = om.org_id
        WHERE w.workspace_id = $1::uuid AND om.user_id = $2::uuid
        """, workspace_id, user_id
    )
    if not has_access:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    # 1. FIXED: Query the ACTUAL DCPG Nodes table
    total_invocations = await conn.fetchval(
        "SELECT count(*) FROM dcpg_nodes WHERE workspace_id = $1::uuid AND node_type = 'SOURCE'", 
        workspace_id
    ) or 0
    
    threats_intercepted = await conn.fetchval(
        "SELECT count(*) FROM dcpg_nodes WHERE workspace_id = $1::uuid AND is_tainted = true", 
        workspace_id
    ) or 0

    # 2. FIXED: Top Attack Vectors from DCPG Nodes
    top_tools_records = await conn.fetch(
        """
        SELECT tool_name, count(*) as hits 
        FROM dcpg_nodes 
        WHERE workspace_id = $1::uuid AND is_tainted = true
        GROUP BY tool_name 
        ORDER BY hits DESC 
        LIMIT 4
        """, workspace_id
    )
    
    safe_throughput = total_invocations - threats_intercepted
    block_rate = round((threats_intercepted / total_invocations * 100), 1) if total_invocations > 0 else 0

    return {
        "metrics": {
            "total_invocations_7d": total_invocations,
            "threats_intercepted_7d": threats_intercepted,
            "block_rate_percentage": block_rate,
            "safe_throughput": safe_throughput,
            "avg_latency_ms": 1.2 # Hardcoded average for SDK fast-path
        },
        "top_attack_vectors": [dict(r) for r in top_tools_records]
    }


@router.get("/{workspace_id}/stream")
async def threat_event_stream(
    workspace_id: str,
    request: Request,
    verified_workspace_id: str = Depends(require_workspace_access)
):
    # 1. Fetch the LIVE connection pool from the app state
    pool = getattr(request.app.state, "db_pool", None)
    if not pool:
        raise HTTPException(status_code=500, detail="Database pool not initialized.")

    async def event_generator() -> AsyncGenerator[str, None]:
        # 2. Safely acquire the connection for the duration of the stream
        async with pool.acquire() as conn:
            queue = asyncio.Queue()
            
            def pg_notify_callback(connection, pid, channel, payload):
                queue.put_nowait(payload)
            
            channel_name = f"workspace_{verified_workspace_id}_alerts"
            await conn.add_listener(channel_name, pg_notify_callback)
            
            try:
                while True:
                    payload_str = await queue.get()
                    yield f"event: threat_alert\ndata: {payload_str}\n\n"
            except asyncio.CancelledError:
                pass
            finally:
                await conn.remove_listener(channel_name, pg_notify_callback)

    return StreamingResponse(event_generator(), media_type="text/event-stream")