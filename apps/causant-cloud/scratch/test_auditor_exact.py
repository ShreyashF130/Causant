import asyncio
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from dotenv import load_dotenv

load_dotenv(r"c:\Users\Shreyash\Causant\apps\causant-cloud\.env")

from src.core.database import init_db_pool, close_db_pool, _pool
from src.services.neurotaint_auditor import NeuroTaintAuditor
from src.core import database

async def main():
    await init_db_pool()
    auditor = NeuroTaintAuditor(database._pool)
    print("Testing auditor sweep on pool:", auditor.pool)
    try:
        async with auditor.pool.acquire() as conn:
            sinks = await conn.fetch(
                """
                SELECT node_id, session_id, workspace_id::text 
                FROM dcpg_nodes 
                WHERE node_type = 'SINK' AND created_at > NOW() - INTERVAL '1 hour'
                """
            )
            print(f"Found {len(sinks)} sinks")
            for sink in sinks:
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
                print(f"Sink {sink['node_id']} lineage count: {len(lineage)}")
                for source in lineage:
                    if source["session_id"] != sink["session_id"] and source["is_tainted"]:
                        if source["is_quarantined"]:
                            continue
                        await conn.execute(
                            """
                            UPDATE vector_chunk_provenance 
                            SET is_quarantined = TRUE, quarantined_at = NOW() 
                            WHERE source_node_id = $1::uuid AND is_quarantined = FALSE
                            """,
                            source["node_id"]
                        )
                        await conn.execute("SELECT pg_notify($1, $2)", f"workspace_{sink['workspace_id']}_alerts", "{}")
        print("Auditor sweep finished completely successfully!")
    except Exception as e:
        import traceback
        traceback.print_exc()
        print("EXCEPTION IN SWEEP:", type(e), e)
    finally:
        await close_db_pool()

if __name__ == "__main__":
    asyncio.run(main())
