# apps/causant-cloud/src/services/neurotaint_auditor.py

import logging
import asyncio
import json
from typing import Optional, List, Dict, Any
import asyncpg

logger = logging.getLogger("causant.forensics.auditor")

class NeuroTaintAuditor:
    def __init__(self, db_pool: asyncpg.Pool):
        self.pool = db_pool

    async def perform_audit_sweep(self, conn: asyncpg.Connection, workspace_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Executes a single cycle-safe recursive DAG audit sweep over recent Sinks.
        Discovers asynchronous taint leakage and updates both vector_chunk_provenance
        and dcpg_nodes with QUARANTINED status.
        """
        quarantined: List[Dict[str, Any]] = []

        query = """
            SELECT node_id, session_id, workspace_id::text 
            FROM public.dcpg_nodes 
            WHERE node_type::text = 'SINK' AND created_at > NOW() - INTERVAL '24 hours'
        """
        params = []
        if workspace_id:
            query += " AND workspace_id = $1::uuid"
            params.append(workspace_id)
        query += " ORDER BY created_at DESC LIMIT 15"

        sinks = await conn.fetch(query, *params)

        for sink in sinks:
            ws_id = sink["workspace_id"]
            if not ws_id:
                continue
            
            # Cycle-safe Recursive SQL Graph Lineage Traversal
            lineage = await conn.fetch(
                """
                WITH RECURSIVE provenance_tree AS (
                    SELECT source_node_id, target_node_id, 1 as depth, ARRAY[source_node_id] as path
                    FROM public.dcpg_edges 
                    WHERE target_node_id = $1::uuid
                    UNION ALL
                    SELECT e.source_node_id, e.target_node_id, pt.depth + 1, pt.path || e.source_node_id
                    FROM public.dcpg_edges e
                    INNER JOIN provenance_tree pt ON e.target_node_id = pt.source_node_id
                    WHERE pt.depth < 10 AND NOT (e.source_node_id = ANY(pt.path))
                )
                SELECT DISTINCT ON (n.node_id)
                    n.node_id, 
                    n.session_id, 
                    n.is_tainted, 
                    n.tool_name, 
                    COALESCE(vcp.is_quarantined, FALSE) as is_quarantined,
                    COALESCE(n.rollback_status, '') as rollback_status,
                    n.tier_triggered,
                    n.delta_sim_score,
                    n.compliance_controls
                FROM public.dcpg_nodes n
                JOIN provenance_tree pt ON n.node_id = pt.source_node_id
                LEFT JOIN public.vector_chunk_provenance vcp ON n.node_id = vcp.source_node_id
                WHERE n.node_type::text = 'SOURCE';
                """,
                sink["node_id"]
            )

            for source in lineage:
                # Flag cross-session taint or un-quarantined tainted source memory
                if source["is_tainted"]:
                    if source["is_quarantined"] or source["rollback_status"] == "QUARANTINED":
                        continue

                    logger.critical(
                        f"[NeuroTaint] Offline Audit Quarantine: Sink {sink['node_id']} "
                        f"linked to tainted source {source['node_id']}"
                    )
                    
                    # A. Tombstone the Vector Chunk in vector_chunk_provenance
                    await conn.execute(
                        """
                        UPDATE public.vector_chunk_provenance 
                        SET is_quarantined = TRUE, quarantined_at = NOW() 
                        WHERE source_node_id = $1::uuid AND is_quarantined = FALSE
                        """,
                        source["node_id"]
                    )

                    # B. Mark node itself as QUARANTINED in dcpg_nodes
                    await conn.execute(
                        """
                        UPDATE public.dcpg_nodes
                        SET rollback_status = 'QUARANTINED'
                        WHERE node_id = $1::uuid
                        """,
                        source["node_id"]
                    )

                    item_data = {
                        "node_id": str(source["node_id"]),
                        "session_id": str(source["session_id"]),
                        "sink_node_id": str(sink["node_id"]),
                        "tool_name": source["tool_name"],
                        "tier_triggered": source["tier_triggered"],
                        "delta_sim_score": source["delta_sim_score"],
                        "rollback_status": "QUARANTINED",
                        "compliance_controls": source["compliance_controls"]
                    }
                    quarantined.append(item_data)

                    # C. Broadcast quarantine event to the Live Dashboard
                    alert_payload = {
                        "node_id": str(source["node_id"]),
                        "session_id": str(source["session_id"]),
                        "tool_name": source["tool_name"],
                        "threat_score": 0.99,
                        "is_tainted": True,
                        "is_blocked": True,
                        "category": "OFFLINE_RAG_QUARANTINE",
                        "latency_ms": 0.0
                    }
                    try:
                        payload_str = json.dumps(alert_payload, separators=(',', ':'))
                        channel_name = f"workspace_{ws_id}_alerts"
                        await conn.execute("SELECT pg_notify($1, $2)", channel_name, payload_str)
                    except Exception:
                        pass

        return quarantined

    async def compute_behavioral_edge_weights(
        self,
        conn: asyncpg.Connection,
        workspace_id: str,
        hours: int = 24,
    ) -> List[Dict[str, Any]]:
        """
        Plane-2 Offline Behavioral Edge Weighting over `dcpg_nodes` & `dcpg_edges`:
        Computes `(src_agent -> dst_tool, frequency, anomaly_score)` tuples.
        """
        rows = await conn.fetch(
            """
            SELECT
                COALESCE(src.tool_name, src.raw_node_id, 'unknown_src') AS src_agent,
                COALESCE(dst.tool_name, dst.raw_node_id, 'unknown_dst') AS dst_tool,
                COUNT(*)::int AS frequency,
                SUM(CASE WHEN dst.is_tainted OR dst.is_blocked THEN 1 ELSE 0 END)::int AS anomaly_count,
                AVG(COALESCE(dst.risk_score, 0.0))::float AS avg_risk_score
            FROM public.dcpg_edges e
            JOIN public.dcpg_nodes src ON e.source_node_id = src.node_id
            JOIN public.dcpg_nodes dst ON e.target_node_id = dst.node_id
            WHERE dst.workspace_id = $1::uuid
              AND dst.created_at > NOW() - ($2::text || ' hours')::interval
            GROUP BY 1, 2
            ORDER BY frequency DESC, anomaly_count DESC
            LIMIT 100
            """,
            workspace_id,
            str(max(1, int(hours))),
        )
        edges: List[Dict[str, Any]] = []
        for r in rows:
            freq = max(1, int(r["frequency"] or 1))
            anom_cnt = int(r["anomaly_count"] or 0)
            avg_risk = float(r["avg_risk_score"] or 0.0)
            anomaly_score = round(min(1.0, max(anom_cnt / freq, avg_risk)), 4)
            edges.append(
                {
                    "src_agent": r["src_agent"],
                    "dst_tool": r["dst_tool"],
                    "frequency": freq,
                    "anomaly_count": anom_cnt,
                    "anomaly_score": anomaly_score,
                }
            )
        return edges

    async def detect_workspace_lethal_trifecta(
        self,
        conn: asyncpg.Connection,
        workspace_id: str,
    ) -> List[Dict[str, Any]]:
        """
        Finds multi-hop sessions in `dcpg_nodes` where tainted external sources
        connect to mutating/egress sinks.
        """
        rows = await conn.fetch(
            """
            SELECT
                n.session_id::text AS session_id,
                ARRAY_AGG(DISTINCT COALESCE(n.tool_name, n.raw_node_id, 'node')) AS nodes,
                BOOL_OR(n.is_tainted) AS has_untrusted,
                BOOL_OR(n.node_type::text = 'SINK' OR n.is_blocked) AS has_egress_sink,
                MAX(COALESCE(n.risk_score, 0.0))::float AS max_risk
            FROM public.dcpg_nodes n
            WHERE n.workspace_id = $1::uuid
              AND n.created_at > NOW() - INTERVAL '7 days'
            GROUP BY n.session_id
            HAVING BOOL_OR(n.is_tainted) AND BOOL_OR(n.node_type::text = 'SINK' OR n.is_blocked)
            ORDER BY MAX(n.created_at) DESC
            LIMIT 25
            """,
            workspace_id,
        )
        return [
            {
                "trace_id": r["session_id"],
                "severity": "CRITICAL",
                "nodes": list(r["nodes"] or []),
                "max_risk": round(float(r["max_risk"] or 0.0), 4),
                "owasp_asi": ["ASI01", "ASI02", "ASI06"],
            }
            for r in rows
        ]

    async def run_audit_cycle(self):
        logger.info("NeuroTaint Background Auditor initialized and entering continuous sweep loop.")
        
        while True:
            try:
                if not self.pool:
                    await asyncio.sleep(5)
                    continue

                async with self.pool.acquire() as conn:
                    await self.perform_audit_sweep(conn)
                await asyncio.sleep(15)

            except Exception as e:
                logger.error(f"[NeuroTaint] Auditor sweep encountered an error: {e}")
                await asyncio.sleep(10)
            
            await asyncio.sleep(5)