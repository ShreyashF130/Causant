import asyncio
import asyncpg
from dotenv import load_dotenv
import os
import hashlib

load_dotenv(r"c:\Users\Shreyash\Causant\apps\causant-cloud\.env")

async def main():
    conn = await asyncpg.connect(os.getenv("SUPABASE_DB_URL"))
    
    # Check dcpg_nodes schema
    rows = await conn.fetch("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'dcpg_nodes'")
    print("dcpg_nodes columns:")
    for r in rows:
        print(f"  {r['column_name']}: {r['data_type']}")
        
    # Check API keys
    key = "cau_live_test1234567890abcdef"
    key_hash = hashlib.sha256(key.strip().encode("utf-8")).hexdigest()
    key_row = await conn.fetchrow("SELECT * FROM public.api_keys WHERE key_hash = $1", key_hash)
    print(f"\nKey {key} found in DB? {bool(key_row)}")
    
    await conn.close()

asyncio.run(main())
