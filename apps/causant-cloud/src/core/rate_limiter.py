import os
import time
import logging
from fastapi import Request, HTTPException, status
import redis.asyncio as redis

logger = logging.getLogger("causant.rate_limiter")

# 1. Distributed Redis Pool (only initialized when REDIS_URL is explicitly configured)
REDIS_URL = (os.getenv("REDIS_URL") or "").strip()
redis_client = (
    redis.from_url(
        REDIS_URL,
        encoding="utf-8",
        decode_responses=True,
        socket_connect_timeout=0.2,
        socket_timeout=0.2,
    )
    if REDIS_URL
    else None
)

# 2. Atomic Lua Token Bucket Script
# Executes in a single tick inside Redis. Impervious to race conditions across workers.
TOKEN_BUCKET_LUA = """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local requested = 1

local last_tokens = tonumber(redis.call("HGET", key, "tokens"))
local last_refreshed = tonumber(redis.call("HGET", key, "last_refreshed"))

if last_tokens == nil then
    last_tokens = capacity
    last_refreshed = now
end

-- Calculate tokens generated since last check
local delta_time = math.max(0, now - last_refreshed)
local current_tokens = math.min(capacity, last_tokens + (delta_time * refill_rate))

if current_tokens >= requested then
    local new_tokens = current_tokens - requested
    redis.call("HSET", key, "tokens", new_tokens)
    redis.call("HSET", key, "last_refreshed", now)
    
    -- Auto-expire keys to prevent memory leaks (TTL = time to fully refill * 2)
    local ttl = math.ceil(capacity / refill_rate) * 2
    redis.call("EXPIRE", key, ttl)
    return 1
else
    return 0
end
"""

from typing import Dict, Tuple

class DistributedRateLimiter:
    def __init__(self):
        self.tier_limits = {
            "FREE": {"capacity": 60, "rate": 1.0},        # 60 req/min
            "PRO": {"capacity": 1200, "rate": 20.0},      # 1200 req/min
            "ENTERPRISE": {"capacity": 6000, "rate": 100.0} # 6000 req/min
        }
        # In dev mode or without configured remote Redis, default to zero-latency in-memory bucket
        is_dev = os.getenv("CAUSANT_ENV", "dev") == "dev"
        self._use_in_memory = is_dev or (redis_client is None)
        self._memory_buckets: Dict[str, Tuple[float, float]] = {}
        try:
            self.script = redis_client.register_script(TOKEN_BUCKET_LUA) if redis_client is not None else None
        except Exception:
            self.script = None
            self._use_in_memory = True

    def _check_in_memory(self, client_id: str, capacity: float, refill_rate: float, now: float) -> bool:
        bucket = self._memory_buckets.get(client_id)
        if bucket is None:
            last_tokens = capacity
            last_refreshed = now
        else:
            last_tokens, last_refreshed = bucket

        delta_time = max(0.0, now - last_refreshed)
        current_tokens = min(capacity, last_tokens + (delta_time * refill_rate))

        if current_tokens >= 1.0:
            self._memory_buckets[client_id] = (current_tokens - 1.0, now)
            if len(self._memory_buckets) > 10000:
                self._memory_buckets = {k: v for k, v in self._memory_buckets.items() if (now - v[1]) < 3600}
            return True
        else:
            self._memory_buckets[client_id] = (current_tokens, now)
            return False

    async def check_rate_limit(self, client_id: str, plan_type: str = "FREE") -> bool:
        limits = self.tier_limits.get(plan_type, self.tier_limits["FREE"])
        now = time.time()

        if self._use_in_memory or not self.script:
            return self._check_in_memory(client_id, limits["capacity"], limits["rate"], now)

        try:
            result = await self.script(
                keys=[f"rate_limit:{client_id}"],
                args=[limits["capacity"], limits["rate"], now]
            )
            return bool(result)
        except Exception as e:
            self._use_in_memory = True
            logger.info("Local Redis is offline; cleanly switched to high-performance in-memory token bucket rate limiter.")
            return self._check_in_memory(client_id, limits["capacity"], limits["rate"], now)


rate_limiter = DistributedRateLimiter()

async def enforce_telemetry_rate_limit(request: Request):
    """FastAPI dependency for telemetry and ingestion routes."""
    api_key = request.headers.get("X-Causant-Api-Key") or request.headers.get("X-API-Key") or request.headers.get("x-api-key")
    auth = request.headers.get("Authorization", "")
    if not api_key and auth.startswith("Bearer cau_"):
        api_key = auth[7:].strip()

    # Identify client safely
    client_id = api_key[:16] if api_key else (request.client.host if request.client else "unknown")
    plan = "PRO" if api_key else "FREE"
    allowed = await rate_limiter.check_rate_limit(client_id, plan_type=plan)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Telemetry ingestion rate limit exceeded. Backoff agent retries.",
            headers={"Retry-After": "30"}
        )