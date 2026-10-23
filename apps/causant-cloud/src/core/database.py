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
    When running in ENFORCER mode, this is a clean no-op (no cloud database credentials required).
    """
    global _pool
    settings = get_settings()

    if getattr(settings, "CAUSANT_DEPLOYMENT_MODE", "HYBRID_DEV") == "ENFORCER":
        logger.info("[ENFORCER Mode] Customer VPC data plane active. Skipping cloud Postgres connection pool.")
        _pool = None
        return None

    target_url = db_url or getattr(settings, "SUPABASE_DB_URL", None)

    if not target_url:
        if getattr(settings, "CAUSANT_DEPLOYMENT_MODE", "HYBRID_DEV") == "HYBRID_DEV":
            logger.warning("[HYBRID_DEV Mode] SUPABASE_DB_URL not configured. Operating with in-memory store.")
            _pool = None
            return None
        raise ValueError("CRITICAL: SUPABASE_DB_URL is missing from environment in CONTROL_PLANE mode.")

    logger.info("Initializing high-performance asyncpg connection pool...")
    try:
        _pool = await asyncpg.create_pool(
            dsn=target_url,
            min_size=5,
            max_size=20,
            command_timeout=10,
            statement_cache_size=0 # Disables prepared statement caching for Supabase / PgBouncer compatibility
        )
    except Exception as e:
        if getattr(settings, "CAUSANT_DEPLOYMENT_MODE", "HYBRID_DEV") == "HYBRID_DEV":
            logger.warning(f"[HYBRID_DEV Mode] Could not connect to database ({e}). Operating in degraded local mode.")
            _pool = None
            return None
        raise

async def close_db_pool():
    """Called on application shutdown to cleanly drain connections."""
    global _pool
    if _pool:
        logger.info("Closing database connection pool...")
        await _pool.close()
        _pool = None

async def get_db_conn() -> AsyncGenerator[Optional[asyncpg.Connection], None]:
    """
    FastAPI Dependency.
    Injects an active database connection from the pool, or None if in ENFORCER or offline mode.
    """
    if _pool is None:
        yield None
        return
    
    async with _pool.acquire() as conn:
        yield conn