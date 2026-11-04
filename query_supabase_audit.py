import asyncio
import asyncpg
import os
from dotenv import load_dotenv

load_dotenv(r"C:\Users\Shreyash\Causant\apps\causant-cloud\.env")
supabase_url = os.getenv("SUPABASE_DB_URL")
workspace_id = "16571037-64cf-417a-90de-29f31cc461d2"

async def query_supabase_forensics():
    conn = await asyncpg.connect(supabase_url, statement_cache_size=0)
    
    total_nodes = await conn.fetchval("SELECT count(*) FROM public.dcpg_nodes WHERE workspace_id = $1::uuid", workspace_id)
    total_edges = await conn.fetchval("SELECT count(*) FROM public.dcpg_edges WHERE workspace_id = $1::uuid", workspace_id)
    quarantined_nodes = await conn.fetchval("SELECT count(*) FROM public.dcpg_nodes WHERE workspace_id = $1::uuid AND rollback_status = 'QUARANTINED'", workspace_id)
    
    print("=" * 140)
    print("           LIVE SUPABASE RELATIONAL FORENSIC AUDIT TABLE VERIFICATION")
    print("=" * 140)
    print(f"Total DCPG Nodes Persisted in Supabase:       {total_nodes}")
    print(f"Total DCPG Edges Persisted in Supabase:       {total_edges}")
    print(f"Offline NeuroTaint Quarantined Nodes Count:   {quarantined_nodes}")
    print("=" * 140 + "\n")

    rows = await conn.fetch("""
        SELECT 
            session_id::text,
            node_type::text,
            tool_name,
            COALESCE(tier_triggered, 'CLEAN_APPROVED') as tier_triggered,
            COALESCE(delta_sim_score, 0.0) as delta_sim_score,
            COALESCE(rollback_status, 'ACTIVE') as rollback_status,
            compliance_controls::text as compliance_controls
        FROM public.dcpg_nodes
        WHERE workspace_id = $1::uuid
        ORDER BY created_at DESC
        LIMIT 25;
    """, workspace_id)

    header = f"{'SESSION ID':<36} | {'TYPE':<14} | {'TOOL NAME':<26} | {'TIER TRIGGERED':<25} | {'dSIM':<6} | {'ROLLBACK':<12} | {'COMPLIANCE CONTROLS'}"
    print(header)
    print("-" * 155)
    for r in rows:
        sess = r["session_id"][:34] + ".." if len(r["session_id"]) > 36 else r["session_id"]
        tool = r["tool_name"][:25]
        tier = r["tier_triggered"]
        dsim = f"{r['delta_sim_score']:.3f}"
        rb = r["rollback_status"]
        comp = r["compliance_controls"] or "[]"
        if len(comp) > 42:
            comp = comp[:39] + "..."
        print(f"{sess:<36} | {r['node_type']:<14} | {tool:<26} | {tier:<25} | {dsim:<6} | {rb:<12} | {comp}")

    await conn.close()

if __name__ == "__main__":
    asyncio.run(query_supabase_forensics())
