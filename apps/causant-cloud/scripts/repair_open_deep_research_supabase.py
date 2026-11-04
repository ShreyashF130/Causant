# apps/causant-cloud/scripts/repair_open_deep_research_supabase.py
import sys
import os
import asyncio
import datetime
import uuid
import json
import hashlib

sys.path.insert(0, os.path.abspath('.'))
sys.path.insert(0, os.path.abspath('apps/causant-cloud'))
sys.path.insert(0, os.path.abspath('packages/causant-core/src'))

from src.core.supabase_client import SUPABASE_REST_CLIENT, _safe_uuid

WORKSPACE_ID = "16571037-64cf-417a-90de-29f31cc461d2"

async def main():
    print("================================================================================", flush=True)
    print(" CAUSANT CLOUD: OPEN DEEP RESEARCH SUPABASE REPAIR & BACKFILL PIPELINE", flush=True)
    print("================================================================================", flush=True)

    if not SUPABASE_REST_CLIENT.is_configured():
        print("ERROR: Supabase REST client is not configured!", flush=True)
        return

    # 1. Row counts BEFORE
    counts_before = await SUPABASE_REST_CLIENT.get_table_counts()
    print("\n[STEP 1] Supabase Live Row Counts (BEFORE):", flush=True)
    for tbl, count in counts_before.items():
        print(f"  - {tbl:<25}: {count}", flush=True)

    client = await SUPABASE_REST_CLIENT._get_client()

    # 2. Fetch all nodes from Supabase
    print("\n[STEP 2] Fetching nodes and sessions from Supabase...", flush=True)
    resp = await client.get(f"/rest/v1/dcpg_nodes?workspace_id=eq.{WORKSPACE_ID}&select=node_id,session_id,tool_name,raw_node_id,lamport_clock,execution_seq,step_index,is_tainted,node_type&limit=3000")
    all_nodes = resp.json() if resp.status_code == 200 else []
    print(f"  Retrieved {len(all_nodes)} nodes from public.dcpg_nodes.", flush=True)

    # Group nodes by session_id
    sessions_nodes_map = {}
    for n in all_nodes:
        sid = str(n.get("session_id"))
        sessions_nodes_map.setdefault(sid, []).append(n)

    print(f"  Discovered {len(sessions_nodes_map)} distinct sessions across nodes.", flush=True)

    # Fetch existing edges
    e_resp = await client.get(f"/rest/v1/dcpg_edges?workspace_id=eq.{WORKSPACE_ID}&select=edge_id,session_id&limit=3000")
    all_edges = e_resp.json() if e_resp.status_code == 200 else []
    sessions_with_edges = {str(e.get("session_id")) for e in all_edges}
    print(f"  Existing edges in public.dcpg_edges: {len(all_edges)} (covering {len(sessions_with_edges)} sessions).", flush=True)

    # 3. Identify sessions needing edges and synthesize them
    print("\n[STEP 3] Synthesizing edges for sessions missing edge links...", flush=True)
    odr_keywords = ("clarify", "research", "supervisor", "deep_research", "search", "tavily", "subgraph", "report")
    
    odr_sessions = []
    edges_to_insert = []
    sessions_to_update = []

    for sid, s_nodes in sessions_nodes_map.items():
        is_odr = any(
            any(kw in str(n.get("tool_name", "")).lower() or kw in str(n.get("raw_node_id", "")).lower() for kw in odr_keywords)
            for n in s_nodes
        )
        source_repo = "langchain-ai/open_deep_research" if is_odr else "causant-sdk"
        if is_odr:
            odr_sessions.append(sid)

        # Check if session needs edges synthesized
        if sid not in sessions_with_edges and len(s_nodes) >= 2:
            sorted_nodes = sorted(
                s_nodes,
                key=lambda x: (int(x.get("lamport_clock", 0)), int(x.get("execution_seq", 0)), int(x.get("step_index", 0)))
            )
            for idx in range(len(sorted_nodes) - 1):
                src_n = sorted_nodes[idx]
                tgt_n = sorted_nodes[idx + 1]
                src_id = str(src_n.get("node_id"))
                tgt_id = str(tgt_n.get("node_id"))
                e_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{sid}:{src_id}->{tgt_id}"))
                is_taint = bool(src_n.get("is_tainted") or tgt_n.get("is_tainted"))

                src_tool = str(src_n.get("tool_name", "")).lower()
                tgt_tool = str(tgt_n.get("tool_name", "")).lower()
                if "supervisor" in src_tool and "research" in tgt_tool:
                    e_type = "PARALLEL_FORK"
                elif "research" in src_tool and "supervisor" in tgt_tool:
                    e_type = "PARALLEL_JOIN"
                elif is_odr:
                    e_type = "DELEGATION_PUSH"
                else:
                    e_type = "CONTROL_FLOW"

                edge_rec = {
                    "edge_id": e_id,
                    "id": e_id,
                    "session_id": sid,
                    "workspace_id": WORKSPACE_ID,
                    "source_node_id": src_id,
                    "target_node_id": tgt_id,
                    "edge_type": e_type,
                    "flow_class": "CONTEXT_INHERITANCE",
                    "detection_tier": "HEURISTIC_OVERRIDE",
                    "confidence_score": 0.95 if is_taint else 1.0,
                    "lamport_clock": int(tgt_n.get("lamport_clock", idx + 1)),
                    "metadata": {"auto_synthesized": True, "source_repo": source_repo, "is_taint": is_taint}
                }
                edges_to_insert.append(edge_rec)

            sess_taint = "TAINTED" if any(n.get("is_tainted") for n in s_nodes) else "CLEAN"
            topology = "TREE" if is_odr else "HYBRID_COMPOSITE"
            sessions_to_update.append({
                "session_id": sid,
                "workspace_id": WORKSPACE_ID,
                "source_repo": source_repo,
                "topology_type": topology,
                "principal_id": "open-deep-researcher" if is_odr else "anonymous",
                "session_taint": sess_taint,
                "verdict": "FLAGGED" if sess_taint == "TAINTED" else "ALLOW",
                "node_count": len(s_nodes),
                "edge_count": len(s_nodes) - 1,
                "saga_rollback_plan": []
            })

    print(f"  Flagged {len(odr_sessions)} sessions as langchain-ai/open_deep_research.", flush=True)
    print(f"  Prepared {len(edges_to_insert)} edges across {len(sessions_to_update)} sessions.", flush=True)

    # 4. Insert synthesized edges in batches
    if edges_to_insert:
        print(f"\n[STEP 4] Upserting {len(edges_to_insert)} synthesized edges into public.dcpg_edges...", flush=True)
        batch_size = 50
        success_edges = 0
        for i in range(0, len(edges_to_insert), batch_size):
            chunk = edges_to_insert[i:i + batch_size]
            ok = await SUPABASE_REST_CLIENT.upsert_edges(chunk)
            if ok:
                success_edges += len(chunk)
            else:
                print(f"  Warning: batch {i//batch_size} failed", flush=True)
        print(f"  Successfully upserted {success_edges} / {len(edges_to_insert)} edges into public.dcpg_edges.", flush=True)

    # Update telemetry_sessions for sessions that got edges
    for sess in sessions_to_update:
        await SUPABASE_REST_CLIENT.upsert_session(sess)

    # 5. Row counts AFTER
    counts_after = await SUPABASE_REST_CLIENT.get_table_counts()
    print("\n================================================================================", flush=True)
    print(" VERIFICATION: SUPABASE ROW COUNTS COMPARISON (BEFORE vs AFTER)", flush=True)
    print("================================================================================", flush=True)
    for tbl in ("telemetry_sessions", "dcpg_nodes", "dcpg_edges", "hitl_challenges", "security_audit_ledger"):
        b = counts_before.get(tbl, 0)
        a = counts_after.get(tbl, 0)
        diff = a - b
        diff_str = f"(+{diff})" if diff > 0 else f"({diff})"
        print(f"  {tbl:<25}: {b:>5} -> {a:>5}  {diff_str}", flush=True)

    print("\nRepair script completed successfully!", flush=True)

if __name__ == "__main__":
    asyncio.run(main())
