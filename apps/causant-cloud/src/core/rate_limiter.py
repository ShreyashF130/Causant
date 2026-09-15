import os
import time
import logging
from fastapi import Request, HTTPException, status
import redis.asyncio as redis

logger = logging.getLogger("causant.rate_limiter")

# 1. Distributed Redis Pool
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
redis_client = redis.from_url(REDIS_URL, encoding="utf-8", decode_responses=True)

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

class DistributedRateLimiter:
    def __init__(self):
        self.tier_limits = {
            "FREE": {"capacity": 60, "rate": 1.0},        # 60 req/min
            "PRO": {"capacity": 1200, "rate": 20.0},      # 1200 req/min
            "ENTERPRISE": {"capacity": 6000, "rate": 100.0} # 6000 req/min
        }
        # Pre-load the script into Redis memory for maximum performance
        self.script = redis_client.register_script(TOKEN_BUCKET_LUA)

    async def check_rate_limit(self, client_id: str, plan_type: str = "FREE") -> bool:
        limits = self.tier_limits.get(plan_type, self.tier_limits["FREE"])
        now = time.time()
        
        try:
            # Execute the atomic Lua script
            result = await self.script(
                keys=[f"rate_limit:{client_id}"],
                args=[limits["capacity"], limits["rate"], now]
            )
            return bool(result)
        except redis.RedisError as e:
            logger.error(f"Redis rate limiter failure: {str(e)}. Failing OPEN.")
            # In enterprise systems, if Redis drops, we fail OPEN (allow traffic) 
            # to prevent a caching outage from taking down the entire data plane.
            return True

rate_limiter = DistributedRateLimiter()

async def enforce_telemetry_rate_limit(request: Request):
    """FastAPI dependency for telemetry and ingestion routes."""
    api_key = request.headers.get("X-Causant-Api-Key")
    
    # Identify client safely
    client_id = api_key[:16] if api_key else request.client.host
    
    # Defaulting to FREE tier limits prior to deeper DB validation
    allowed = await rate_limiter.check_rate_limit(client_id, plan_type="FREE")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Telemetry ingestion rate limit exceeded. Backoff agent retries.",
            headers={"Retry-After": "30"}
        )