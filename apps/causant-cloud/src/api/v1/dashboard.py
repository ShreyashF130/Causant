# apps/causant-cloud/src/api/v1/dashboard.py
import logging
from fastapi import APIRouter, Depends, HTTPException, status
import asyncpg

from src.core.security import require_workspace_access
from src.core.database import get_db_conn

logger = logging.getLogger("causant.cloud.dashboard")

# THIS IS THE MISSING VARIABLE YOUR main.py IS LOOKING FOR
router = APIRouter(prefix="/dashboard", tags=["Analytics & Dashboard"])

@router.get("/{workspace_id}/metrics")
async def get_dashboard_metrics(
    workspace_id: str,
    verified_workspace_id: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Fetches the high-level metrics for the Next.js Dashboard overview.
    In a production monopoly, this queries the telemetry tables.
    """
    try:
        row = await conn.fetchrow(
            """
            SELECT
                COUNT(*)::int AS total_requests_24h,
                COALESCE(SUM(CASE WHEN is_blocked THEN 1 ELSE 0 END), 0)::int AS threats_blocked_24h,
                COALESCE(PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY causant_overhead_ms), 0.14)::float AS p50_latency_ms
            FROM public.telemetry_sessions
            WHERE workspace_id = $1::uuid
              AND created_at > NOW() - INTERVAL '24 hours'
            """,
            verified_workspace_id,
        )
        active_keys = await conn.fetchval(
            "SELECT COUNT(*)::int FROM public.api_keys WHERE workspace_id = $1::uuid AND COALESCE(is_active, TRUE) = TRUE",
            verified_workspace_id,
        )
        total_req = int(row["total_requests_24h"] or 0) if row else 0
        blocked_req = int(row["threats_blocked_24h"] or 0) if row else 0
        p50_ms = round(float(row["p50_latency_ms"] or 0.0), 2) if row else 0.0
        fast_path_pct = round(((total_req - blocked_req) / total_req) * 100.0, 1) if total_req > 0 else 100.0

        metrics = {
            "total_requests_24h": total_req,
            "threats_blocked_24h": blocked_req,
            "active_api_keys": int(active_keys or 0),
            "fast_path_percent": fast_path_pct,
            "p50_latency_ms": p50_ms,
            "system_health": "operational",
        }
        
        return {
            "status": "success",
            "workspace_id": verified_workspace_id,
            "metrics": metrics
        }
        
    except Exception as e:
        logger.error(f"Failed to fetch dashboard metrics: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to aggregate dashboard telemetry."
        )