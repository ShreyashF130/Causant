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