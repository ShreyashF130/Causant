# apps/causant-cloud/src/services/neurotaint_auditor.py

import logging
import asyncio
import json
import asyncpg

logger = logging.getLogger("causant.forensics.auditor")

class NeuroTaintAuditor:
    def __init__(self, db_pool: asyncpg.Pool):
        self.pool = db_pool

    async def run_audit_cycle(self):
        logger.info("NeuroTaint Background Auditor initialized and entering continuous sweep loop.")
        
        while True:
            try:
                async with self.pool.acquire() as conn:
                    # 1. Fetch trailing window Sinks AND their workspace_id
                    sinks = await conn.fetch(
                        """
                        SELECT node_id, session_id, workspace_id::text 
                        FROM dcpg_nodes 
                        WHERE node_type = 'SINK' AND created_at > NOW() - INTERVAL '1 hour'
                        """
                    )

                    for sink in sinks:
                        workspace_id = sink["workspace_id"]
                        
                        # 2. Recursive SQL Graph Lineage Traversal
                        lineage = await conn.fetch(
                            """
                            WITH RECURSIVE provenance_tree AS (
                                SELECT source_node_id, target_node_id
                                FROM dcpg_edges 
                                WHERE target_node_id = $1::uuid
                                UNION
                                SELECT e.source_node_id, e.target_node_id
                                FROM dcpg_edges e
                                INNER JOIN provenance_tree pt ON e.target_node_id = pt.source_node_id
                            )
                            SELECT n.node_id, n.session_id, n.is_tainted, n.tool_name, vcp.is_quarantined
                            FROM dcpg_nodes n
                            JOIN provenance_tree pt ON n.node_id = pt.source_node_id
                            LEFT JOIN vector_chunk_provenance vcp ON n.node_id = vcp.source_node_id
                            WHERE n.node_type = 'SOURCE';
                            """,
                            sink["node_id"]
                        )

                        # 3. Detect Asynchronous Reuse & Issue Quarantines 
                        for source in lineage:
                            if source["session_id"] != sink["session_id"] and source["is_tainted"]:
                                # Skip if already quarantined
                                if source["is_quarantined"]:
                                    continue

                                logger.critical(
                                    f"[NeuroTaint] Asynchronous Taint Leakage: Sink {sink['node_id']} "
                                    f"influenced by historical source {source['node_id']}"
                                )
                                
                                # A. Tombstone the Vector Chunk in the database
                                await conn.execute(
                                    """
                                    UPDATE vector_chunk_provenance 
                                    SET is_quarantined = TRUE, quarantined_at = NOW() 
                                    WHERE source_node_id = $1::uuid AND is_quarantined = FALSE
                                    """,
                                    source["node_id"]
                                )

                                # B. TRANSPARENCY FIX: Broadcast the quarantine event to the Live Dashboard
                                alert_payload = {
                                    "node_id": str(source["node_id"]),
                                    "session_id": str(source["session_id"]),
                                    "tool_name": source["tool_name"],
                                    "threat_score": 0.99,
                                    "is_tainted": True,
                                    "is_blocked": True, # It is blocked from future retrieval
                                    "category": "OFFLINE_RAG_QUARANTINE",
                                    "latency_ms": 0.0
                                }
                                
                                payload_str = json.dumps(alert_payload, separators=(',', ':'))
                                channel_name = f"workspace_{workspace_id}_alerts"
                                
                                # Fire the SSE Notification to the Next.js frontend
                                await conn.execute("SELECT pg_notify($1, $2)", channel_name, payload_str)

            except Exception as e:
                logger.error(f"[NeuroTaint] Auditor sweep encountered an error: {e}")
            
            await asyncio.sleep(5)