# apps/causant-cloud/src/core/database.py
import asyncpg
import logging
from typing import AsyncGenerator, Optional
from src.core.config import get_settings

logger = logging.getLogger("causant.database")
_pool: Optional[asyncpg.Pool] = None

async def init_db_pool(db_url: Optional[str] = None):
    """
    Called on application startup to establish the PgBouncer-safe pool.
    Accepts an explicit URL or falls back to settings.SUPABASE_DB_URL.
    """
    global _pool
    settings = get_settings()
    target_url = db_url or settings.SUPABASE_DB_URL

    if not target_url:
        raise ValueError("CRITICAL: SUPABASE_DB_URL is missing from environment.")

    logger.info("Initializing high-performance asyncpg connection pool...")
    _pool = await asyncpg.create_pool(
        dsn=target_url,
        min_size=5,
        max_size=20,
        command_timeout=10,
        # Enterprise fix: Disables prepared statement caching for Supabase / PgBouncer compatibility
        statement_cache_size=0 
    )

async def close_db_pool():
    """Called on application shutdown to cleanly drain connections."""
    global _pool
    if _pool:
        logger.info("Closing database connection pool...")
        await _pool.close()
        _pool = None

async def get_db_conn() -> AsyncGenerator[asyncpg.Connection, None]:
    """
    FastAPI Dependency.
    Injects an active database connection from the pool.
    """
    if _pool is None:
        raise RuntimeError("Database pool is not initialized. Lifespan boot failed.")
    
    async with _pool.acquire() as conn:
        yield conn