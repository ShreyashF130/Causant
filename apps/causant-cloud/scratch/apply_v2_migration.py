import asyncio
import asyncpg
import os
from dotenv import load_dotenv

load_dotenv(r"c:\Users\Shreyash\Causant\apps\causant-cloud\.env")

async def apply_migration():
    conn = await asyncpg.connect(os.getenv("SUPABASE_DB_URL"))
    print("Connected to Supabase. Applying full SUPABASE_V2_MIGRATION.sql...")
    
    with open(r"c:\Users\Shreyash\Causant\SUPABASE_V2_MIGRATION.sql", "r", encoding="utf-8") as f:
        sql = f.read()

    try:
        await conn.execute(sql)
        print("SUCCESS: Full SUPABASE_V2_MIGRATION.sql applied cleanly!")
    except Exception as e:
        print("Error executing full script:", e)

    # Verify rollback_status column exists in dcpg_nodes
    col = await conn.fetchrow("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'dcpg_nodes' AND column_name = 'rollback_status'")
    print("Verification - rollback_status in dcpg_nodes:", col)

    col2 = await conn.fetchrow("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'dcpg_nodes' AND column_name = 'compliance_controls'")
    print("Verification - compliance_controls in dcpg_nodes:", col2)

    await conn.close()

if __name__ == "__main__":
    asyncio.run(apply_migration())
