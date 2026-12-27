# apps/causant-cloud/src/core/database.py
import asyncio
import asyncpg
import logging
from typing import AsyncGenerator, Optional
from src.core.config import get_settings

logger = logging.getLogger("causant.database")
_pool: Optional[asyncpg.Pool] = None

STARTUP_MIGRATION_SQL = """
CREATE TABLE IF NOT EXISTS public.telemetry_sessions (
  session_id text PRIMARY KEY,
  workspace_id text NOT NULL,
  source_repo text DEFAULT 'causant-sdk',
  topology_type text NOT NULL DEFAULT 'HYBRID_COMPOSITE',
  principal_id text DEFAULT 'anonymous',
  session_taint text DEFAULT 'CLEAN',
  verdict text DEFAULT 'ALLOW',
  violation_code text,
  node_count integer DEFAULT 0,
  edge_count integer DEFAULT 0,
  saga_rollback_plan jsonb DEFAULT '[]'::jsonb,
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  updated_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.security_audit_ledger (
  event_id text PRIMARY KEY,
  workspace_id text NOT NULL,
  trace_id text NOT NULL,
  challenge_id text,
  event_type text NOT NULL,
  actor_id text NOT NULL,
  tool_name text,
  verdict text NOT NULL,
  details jsonb DEFAULT '{}'::jsonb,
  created_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.hitl_challenges (
  challenge_id text PRIMARY KEY,
  workspace_id text NOT NULL,
  trace_id text NOT NULL,
  tool_name text NOT NULL,
  canonical_args_json jsonb NOT NULL,
  challenge_hash text NOT NULL,
  principal_id text NOT NULL,
  principal_roles jsonb NOT NULL DEFAULT '[]'::jsonb,
  delegation_chain jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'PENDING',
  approver_id text NULL,
  decision_reason text NULL,
  saga_rollback_plan jsonb NOT NULL DEFAULT '[]'::jsonb,
  expires_at timestamp with time zone NOT NULL,
  decided_at timestamp with time zone NULL,
  created_at timestamp with time zone NOT NULL DEFAULT now()
);
"""

async def run_startup_migrations(pool: asyncpg.Pool):
    """Executes non-destructive startup migrations to ensure core tables exist."""
    try:
        async with pool.acquire(timeout=5.0) as conn:
            await conn.execute(STARTUP_MIGRATION_SQL)
            logger.info("Non-destructive startup schema auto-migrations applied successfully.")
    except Exception as e:
        logger.warning(f"Startup schema migration note (may already exist or managed via Supabase REST): {e}")

def get_pool() -> Optional[asyncpg.Pool]:
    """Returns the global database connection pool."""
    global _pool
    return _pool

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
        _pool = await asyncio.wait_for(
            asyncpg.create_pool(
                dsn=target_url,
                min_size=1,
                max_size=10,
                command_timeout=5,
                timeout=2.0,
                statement_cache_size=0 # Disables prepared statement caching for Supabase / PgBouncer compatibility
            ),
            timeout=3.0
        )
        if _pool:
            import os
            if os.getenv("CAUSANT_ENV", "dev").lower() not in ("prod", "production"):
                await run_startup_migrations(_pool)
            else:
                logger.info("[production] Skipping legacy startup auto-migrations (use explicit SQL migrations).")
    except Exception as e:
        if getattr(settings, "CAUSANT_DEPLOYMENT_MODE", "HYBRID_DEV") == "HYBRID_DEV":
            logger.warning(f"[HYBRID_DEV Mode] Could not connect via raw TCP asyncpg ({e}). Utilizing resilient Supabase REST client.")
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

async def set_rls_workspace(conn: asyncpg.Connection, workspace_id: str) -> None:
    """
    Activates PostgreSQL Row-Level Security tenant isolation for the current transaction.
    Matches policy: current_setting('app.current_workspace_id', true).
    """
    if conn is not None and workspace_id:
        await conn.execute(
            "SELECT set_config('app.current_workspace_id', $1, true)",
            str(workspace_id),
        )


async def get_db_conn() -> AsyncGenerator[Optional[asyncpg.Connection], None]:
    """
    FastAPI Dependency.
    Injects an active database connection from the pool, or None if in ENFORCER or offline mode.
    Acquires strictly inside try/except so endpoint HTTPExceptions propagate cleanly without
    triggering RuntimeError('generator didn't stop after athrow()').
    """
    if _pool is None:
        yield None
        return

    conn: Optional[asyncpg.Connection] = None
    try:
        conn = await _pool.acquire(timeout=1.5)
    except Exception as e:
        logger.warning(f"Database connection acquisition timed out or failed ({e}). Yielding fallback None.")
        yield None
        return

    try:
        yield conn
    finally:
        if conn is not None:
            try:
                await _pool.release(conn)
            except Exception as e:
                logger.warning(f"Failed to release database connection cleanly: {e}")
