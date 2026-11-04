import asyncio, os, sys
sys.path.insert(0, os.path.abspath('apps/causant-cloud'))
from dotenv import load_dotenv
load_dotenv('apps/causant-cloud/.env')
from src.core.supabase_client import SUPABASE_REST_CLIENT

async def analyze():
    client = await SUPABASE_REST_CLIENT._get_client()
    
    # 1. Fetch all sessions
    resp = await client.get('/rest/v1/telemetry_sessions?select=session_id,source_repo,topology_type,node_count,edge_count')
    sessions = resp.json()
    print(f"Total sessions fetched: {len(sessions)}")
    
    # 2. Fetch all nodes with session_id, tool_name, raw_node_id
    n_resp = await client.get('/rest/v1/dcpg_nodes?select=session_id,tool_name,raw_node_id,node_type')
    all_nodes = n_resp.json()
    print(f"Total nodes fetched: {len(all_nodes)}")
    
    nodes_by_session = {}
    for n in all_nodes:
        sid = n.get('session_id')
        if sid not in nodes_by_session:
            nodes_by_session[sid] = []
        nodes_by_session[sid].append(n)
        
    categories = {
        'TauricResearch/TradingAgents': 0,
        'langchain-ai/open_deep_research': 0,
        'Universal-Multi-Topology-Suite': 0,
        'Enterprise-Governance-HITL': 0,
        'causant-sdk': 0,
        'other': 0
    }
    
    for s in sessions:
        sid = s['session_id']
        curr_repo = s.get('source_repo')
        nodes = nodes_by_session.get(sid, [])
        tool_names = [str(n.get('tool_name') or n.get('raw_node_id') or '').lower() for n in nodes]
        all_tools_str = ' '.join(tool_names)
        
        # Classification rule
        if curr_repo == 'langchain-ai/open_deep_research' or any(k in all_tools_str for k in ('clarify', 'supervisor', 'researcher', 'brief', 'compress_research')):
            categories['langchain-ai/open_deep_research'] += 1
        elif any(k in all_tools_str for k in ('news', 'trade', 'market', 'debate', 'analyst', 'terminalnode', 'portfolio', 'finance')):
            categories['TauricResearch/TradingAgents'] += 1
        elif any(k in all_tools_str for k in ('payroll', 'hr', 'disburse', 'governance', 'director', 'hitl')):
            categories['Enterprise-Governance-HITL'] += 1
        elif any(k in all_tools_str for k in ('router', 'worker', 'hop', 'fork', 'diamond', 'star', 'cycle', 'compliance')):
            categories['Universal-Multi-Topology-Suite'] += 1
        elif curr_repo in categories:
            categories[curr_repo] += 1
        else:
            categories['other'] += 1
            
    print("Classified sessions preview:")
    for k, v in categories.items():
        print(f"  {k}: {v}")

asyncio.run(analyze())
