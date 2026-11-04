import sys, os, asyncio
sys.path.insert(0, os.path.abspath('apps/causant-cloud'))
from src.core.supabase_client import SUPABASE_REST_CLIENT

async def check():
    client = await SUPABASE_REST_CLIENT._get_client()
    fake_names = [
        'recruiter', 'main_hr', 'Debate Moderator', 'Risk Officer',
        'Order Router', 'Risk Officer Agent', 'Execution Order Router'
    ]
    for name in fake_names:
        resp = await client.get(f'/rest/v1/dcpg_nodes?raw_node_id=eq.{name}&select=node_id,raw_node_id,tool_name,session_id')
        items = resp.json() if resp.status_code == 200 else []
        print(f'dcpg_nodes raw_node_id="{name}": {len(items)} found')
        for it in items:
            print(f'   ID: {it.get("node_id")}, Session: {it.get("session_id")}')

    resp = await client.get('/rest/v1/dcpg_nodes?raw_node_id=ilike.*recruiter*&select=node_id,raw_node_id')
    print('ilike *recruiter*:', resp.json() if resp.status_code == 200 else resp.status_code)

    resp = await client.get('/rest/v1/dcpg_nodes?raw_node_id=ilike.*main_hr*&select=node_id,raw_node_id')
    print('ilike *main_hr*:', resp.json() if resp.status_code == 200 else resp.status_code)

if __name__ == '__main__':
    asyncio.run(check())

