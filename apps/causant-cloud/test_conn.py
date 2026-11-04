import asyncio
import asyncpg
import os
from dotenv import load_dotenv

load_dotenv(r"c:\Users\Shreyash\Causant\apps\causant-cloud\.env")

async def test_urls():
    candidates = [
        os.getenv("SUPABASE_DB_URL"),
        "postgresql://postgres.ivakpndfaazrennghmku:BoloJubaaKesari@aws-0-ap-south-1.pooler.supabase.com:6543/postgres",
        "postgresql://postgres:BoloJubaaKesari@db.ivakpndfaazrennghmku.supabase.co:5432/postgres",
        "postgresql://postgres.ivakpndfaazrennghmku:BoloJubaaKesari@aws-0-ap-south-1.pooler.supabase.com:5432/postgres?sslmode=require"
    ]
    for url in candidates:
        if not url:
            continue
        print(f"Testing {url[:50]}...")
        try:
            conn = await asyncio.wait_for(
                asyncpg.connect(url, statement_cache_size=0),
                timeout=4.0
            )
            val = await conn.fetchval("SELECT 1")
            print(f"SUCCESS with {url[:50]}: {val}")
            await conn.close()
            return url
        except Exception as e:
            print(f"Failed {url[:50]}: {e}")
    return None

if __name__ == "__main__":
    asyncio.run(test_urls())

