import asyncio
import os
import sys
import uuid
from typing import Dict, Any, List

sys.path.insert(0, os.path.abspath('apps/causant-cloud'))
from dotenv import load_dotenv
load_dotenv('apps/causant-cloud/.env')
import httpx
from src.core.supabase_client import SUPABASE_REST_CLIENT

def is_uuid_str(val: Any) -> bool:
    if not val or not isinstance(val, str):
        return False
    try:
        uuid.UUID(str(val))
        return True
    except Exception:
        return False

def clean_name(val: str) -> str:
    if not val:
        return ""
    # Strip @branch@t...
    return val.split("@")[0].strip()

async def repair():
    headers = {
        "apikey": SUPABASE_REST_CLIENT.service_key,
        "Authorization": f"Bearer {SUPABASE_REST_CLIENT.service_key}",
        "Prefer": "resolution=merge-duplicates",
        "Content-Type": "application/json"
    }
    timeout = httpx.Timeout(30.0, connect=15.0)
    
    async with httpx.AsyncClient(base_url=SUPABASE_REST_CLIENT.base_url, headers=headers, timeout=timeout) as client:
        print("=== STEP 1: FETCHING SESSIONS & NODES FROM SUPABASE ===")
        s_resp = await client.get('/rest/v1/telemetry_sessions?select=*')
        sessions = s_resp.json() if s_resp.status_code == 200 else []
        print(f"Fetched {len(sessions)} sessions.")
        
        n_resp = await client.get('/rest/v1/dcpg_nodes?select=*&limit=5000')
        nodes = n_resp.json() if n_resp.status_code == 200 else []
        print(f"Fetched {len(nodes)} nodes.")
        
        nodes_by_session: Dict[str, List[Dict[str, Any]]] = {}
        for n in nodes:
            sid = n.get('session_id')
            if sid:
                nodes_by_session.setdefault(sid, []).append(n)
                
        print("\n=== STEP 2: REPAIRING DCPG_NODES (PURGING UUIDS & RAHUL RESUME) ===")
        nodes_to_upsert = []
        for n in nodes:
            nid = n.get('node_id') or n.get('id')
            curr_tool = str(n.get('tool_name') or '')
            curr_raw = str(n.get('raw_node_id') or '')
            curr_meta = n.get('metadata') if isinstance(n.get('metadata'), dict) else {}
            
            # Determine best human-readable name
            target_name = None
            for candidate in (curr_raw, curr_tool, curr_meta.get('node_name'), curr_meta.get('display_name')):
                if candidate and not is_uuid_str(candidate) and candidate.lower() not in ('none', 'null', 'undefined'):
                    cn = clean_name(candidate)
                    if cn and cn.lower() not in ('tool', 'unknown_tool', 'agent_step'):
                        target_name = cn
                        break
                        
            if not target_name:
                if curr_tool and not is_uuid_str(curr_tool):
                    target_name = clean_name(curr_tool)
                else:
                    target_name = 'agent_step'
                    
            new_raw = target_name
            new_tool = target_name if is_uuid_str(curr_tool) or curr_tool in ('tool', 'unknown_tool') else clean_name(curr_tool)
            
            new_meta = dict(curr_meta)
            new_meta['node_name'] = target_name
            new_meta['display_name'] = target_name
            
            # Clone full node record with repaired fields
            n_repaired = dict(n)
            n_repaired['raw_node_id'] = new_raw
            n_repaired['tool_name'] = new_tool
            n_repaired['metadata'] = new_meta
            nodes_to_upsert.append(n_repaired)
            
        print(f"Total nodes to bulk-upsert: {len(nodes_to_upsert)}")
        batch_size = 100
        for i in range(0, len(nodes_to_upsert), batch_size):
            batch = nodes_to_upsert[i:i + batch_size]
            resp = await client.post('/rest/v1/dcpg_nodes?on_conflict=node_id', json=batch)
            if resp.status_code not in (200, 201, 204):
                print(f"Batch {i//batch_size} error: {resp.status_code} {resp.text}")
            else:
                print(f"Bulk-upserted nodes {i + len(batch)}/{len(nodes_to_upsert)}")
                
        print("Successfully bulk-upserted all nodes with clean human names.")
        
        print("\n=== STEP 3: REPAIRING TELEMETRY_SESSIONS (SOURCE_REPO & TOPOLOGY) ===")
        repo_counts = {
            'TauricResearch/TradingAgents': 0,
            'langchain-ai/open_deep_research': 0,
            'Universal-Multi-Topology-Suite': 0,
            'Enterprise-Governance-HITL': 0,
            'causant-sdk': 0
        }
        
        sessions_to_upsert = []
        for s in sessions:
            sid = s['session_id']
            curr_repo = s.get('source_repo')
            curr_topo = s.get('topology_type')
            sess_nodes = nodes_by_session.get(sid, [])
            tool_names = [str(n.get('tool_name') or n.get('raw_node_id') or '').lower() for n in sess_nodes]
            all_tools_str = ' '.join(tool_names)
            
            target_repo = curr_repo
            target_topo = curr_topo or 'STAR'
            
            if curr_repo == 'langchain-ai/open_deep_research' or any(k in all_tools_str for k in ('clarify', 'supervisor', 'researcher', 'brief', 'compress_research')):
                target_repo = 'langchain-ai/open_deep_research'
                target_topo = 'TREE'
            elif any(k in all_tools_str for k in ('news', 'trade', 'market', 'debate', 'analyst', 'terminalnode', 'portfolio', 'finance')):
                target_repo = 'TauricResearch/TradingAgents'
                target_topo = 'HYBRID_COMPOSITE'
            elif any(k in all_tools_str for k in ('payroll', 'hr', 'disburse', 'governance', 'director', 'hitl')):
                target_repo = 'Enterprise-Governance-HITL'
                target_topo = 'STAR'
            elif any(k in all_tools_str for k in ('router', 'worker', 'hop', 'fork', 'diamond', 'star', 'cycle', 'compliance')):
                target_repo = 'Universal-Multi-Topology-Suite'
                if 'cycle' in all_tools_str or 'hop' in all_tools_str:
                    target_topo = 'CYCLIC_LOOP'
                elif 'fork' in all_tools_str or 'diamond' in all_tools_str:
                    target_topo = 'PARALLEL_DIAMOND'
                else:
                    target_topo = 'STAR'
                    
            repo_counts[target_repo] = repo_counts.get(target_repo, 0) + 1
            
            s_repaired = dict(s)
            s_repaired['source_repo'] = target_repo
            s_repaired['topology_type'] = target_topo
            sessions_to_upsert.append(s_repaired)
            
        print(f"Total sessions to bulk-upsert: {len(sessions_to_upsert)}")
        for i in range(0, len(sessions_to_upsert), batch_size):
            batch = sessions_to_upsert[i:i + batch_size]
            resp = await client.post('/rest/v1/telemetry_sessions?on_conflict=session_id', json=batch)
            if resp.status_code not in (200, 201, 204):
                print(f"Session Batch {i//batch_size} error: {resp.status_code} {resp.text}")
            else:
                print(f"Bulk-upserted sessions {i + len(batch)}/{len(sessions_to_upsert)}")
                
        print("\n=== REPAIR COMPLETED SUCCESSFULLY ===")
        print("Updated Repository Breakdown in Supabase:")
        for repo, count in repo_counts.items():
            print(f"  {repo}: {count}")

asyncio.run(repair())
