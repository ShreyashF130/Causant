import asyncio
import asyncpg
import os
from dotenv import load_dotenv

load_dotenv(r"c:\Users\Shreyash\Causant\apps\causant-cloud\.env")

async def test():
    conn = await asyncpg.connect(os.getenv('SUPABASE_DB_URL'))
    try:
        col = await conn.fetchrow("SELECT column_name FROM information_schema.columns WHERE table_name = 'dcpg_nodes' AND column_name = 'rollback_status'")
        print("rollback_status in dcpg_nodes?", bool(col))
    finally:
        await conn.close()

if __name__ == "__main__":
    asyncio.run(test())
