import sys, os, asyncio
sys.path.insert(0, os.path.abspath('apps/causant-cloud'))
from src.core.supabase_client import SUPABASE_REST_CLIENT

async def check():
    client = await SUPABASE_REST_CLIENT._get_client()
    resp = await client.get('/rest/v1/hitl_challenges?select=*')
    chals = resp.json() if resp.status_code == 200 else []
    print(f'Total hitl_challenges: {len(chals)}')
    for c in chals:
        cid = c.get('challenge_id')
        st = c.get('status')
        tr = c.get('trace_id')
        tool = c.get('tool_name')
        ca = c.get('created_at')
        print(f'  ID: {cid}, status: {st}, trace_id: {tr}, tool_name: {tool}, created: {ca}')

if __name__ == '__main__':
    asyncio.run(check())

