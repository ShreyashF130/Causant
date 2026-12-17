# apps/causant-cloud/src/core/security.py

import os
import time
import uuid
import hashlib
import logging
import threading
from enum import Enum
from typing import Dict, Tuple, Optional
import jwt
from jwt import PyJWKClient
import asyncpg
from fastapi import Depends, HTTPException, Header, Security, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from src.core.config import get_settings
from src.core.database import get_db_conn, get_pool

logger = logging.getLogger("causant.security")
settings = get_settings()

bearer_scheme = HTTPBearer(auto_error=False)


class PlanType(str, Enum):
    FREE = "free"
    PRO = "pro"
    ENTERPRISE = "enterprise"


# ============================================================================
# 0. ASYMMETRIC CRYPTOGRAPHY INITIALIZATION
# ============================================================================
if not hasattr(settings, 'SUPABASE_URL') or not settings.SUPABASE_URL:
    logger.critical("SUPABASE_URL is missing. Asymmetric JWT validation will fail.")

# Strip trailing slash to avoid malformed JWKS endpoint URLs
_base_supabase_url = settings.SUPABASE_URL.rstrip('/')
jwks_url = f"{_base_supabase_url}/auth/v1/.well-known/jwks.json"
jwks_client = PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=3600)


# ============================================================================
# 1. IN-MEMORY API KEY CACHE (Thread-Safe Data Plane Accelerator)
# ============================================================================
class ApiKeyMemoryCache:
    """Thread-safe TTL cache guaranteeing sub-millisecond telemetry authentication."""
    
    def __init__(self, ttl_seconds: float = 60.0, max_entries: int = 10000):
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._cache: Dict[str, Tuple[str, str, float]] = {}
        self._lock = threading.Lock()

    def get(self, key_hash: str) -> Optional[Tuple[str, str]]:
        now = time.time()
        with self._lock:
            if key_hash in self._cache:
                workspace_id, plan_type, expiry = self._cache[key_hash]
                if now < expiry:
                    return workspace_id, plan_type
                del self._cache[key_hash]
        return None

    def set(self, key_hash: str, workspace_id: str, plan_type: str):
        now = time.time()
        with self._lock:
            if len(self._cache) >= self.max_entries:
                self._prune(now)
            self._cache[key_hash] = (workspace_id, plan_type, now + self.ttl_seconds)

    def invalidate(self, key_hash: str):
        with self._lock:
            self._cache.pop(key_hash, None)

    def clear(self):
        with self._lock:
            self._cache.clear()

    def _prune(self, now: float):
        expired = [k for k, v in self._cache.items() if now >= v[2]]
        for k in expired:
            del self._cache[k]


api_key_cache = ApiKeyMemoryCache(ttl_seconds=60.0)


# ============================================================================
# 2. SDK API KEY AUTHENTICATION (Data Plane / High-Throughput)
# ============================================================================
def is_production_mode() -> bool:
    env = os.getenv("CAUSANT_ENV", os.getenv("ENVIRONMENT", getattr(settings, "ENVIRONMENT", "development"))).lower()
    return env in ("production", "prod")


def is_unauth_dev_mode() -> bool:
    """Only true when CAUSANT_ENV=local_dev AND CAUSANT_ALLOW_UNAUTH_DEV=true explicitly."""
    return (
        not is_production_mode()
        and os.getenv("CAUSANT_ENV", "").strip().lower() == "local_dev"
        and os.getenv("CAUSANT_ALLOW_UNAUTH_DEV", "").strip().lower() == "true"
    )


def hash_api_key(raw_key: str) -> str:
    """One-way SHA-256 hashing prevents API key compromise on database leak."""
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def _safe_uuid_str(val: str) -> Optional[str]:
    """Guarantees valid UUID format before sending to SQL queries."""
    try:
        return str(uuid.UUID(str(val)))
    except (ValueError, AttributeError, TypeError):
        return None


async def verify_causant_api_key(
    request: Request = None,
    x_causant_api_key: Optional[str] = Header(None, alias="X-Causant-Api-Key"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    auth_header: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    conn: Optional[asyncpg.Connection] = Depends(get_db_conn)
) -> Tuple[str, str]:
    """
    Validates machine-to-cloud SDK keys.
    Returns: Tuple[workspace_id: str, plan_type: str] ('free', 'pro', 'enterprise')
    """
    raw_key = x_causant_api_key or x_api_key
    if not raw_key and request:
        raw_key = request.headers.get("x-causant-api-key") or request.headers.get("x-api-key")
    if not raw_key and auth_header and auth_header.credentials:
        raw_key = auth_header.credentials

    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API Key. Provide via 'X-Causant-Api-Key', 'X-API-Key' header or Bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    clean_key = raw_key.strip()
    valid_prefixes = ("cau_live_", "cau_test_", "csnt_live_", "csnt_test_")
    if not any(clean_key.startswith(p) for p in valid_prefixes):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid key prefix. Keys must start with 'cau_live_', 'cau_test_', 'csnt_live_', or 'csnt_test_'."
        )

    key_hash = hash_api_key(clean_key)

    # Fast Path (In-Memory Cache)
    cached_result = api_key_cache.get(key_hash)
    if cached_result:
        return cached_result

    # 1. Check PostgreSQL asyncpg pool if available
    row = None
    if conn:
        try:
            row = await conn.fetchrow(
                """
                SELECT 
                    k.workspace_id, 
                    k.is_revoked, 
                    COALESCE(o.plan_type::text, 'free') as plan_type
                FROM public.api_keys k 
                JOIN public.workspaces w ON k.workspace_id = w.workspace_id
                JOIN public.organizations o ON w.org_id = o.org_id
                WHERE k.key_hash = $1
                """,
                key_hash
            )
        except Exception as e:
            logger.warning(f"Database lookup for API key failed: {e}")

    # 2. Check Supabase REST client (HTTPS) fallback
    if not row:
        from src.core.supabase_client import SUPABASE_REST_CLIENT
        try:
            client = await SUPABASE_REST_CLIENT._get_client()
            r = await client.get(f"/rest/v1/api_keys?key_hash=eq.{key_hash}&limit=1")
            if r.status_code == 200 and r.json():
                kdata = r.json()[0]
                row = {
                    "workspace_id": kdata["workspace_id"],
                    "is_revoked": kdata.get("is_revoked", False),
                    "plan_type": "pro"
                }
        except Exception as e:
            logger.debug(f"Supabase REST key lookup notice: {e}")

    if row:
        if row["is_revoked"]:
            api_key_cache.invalidate(key_hash)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="This API Key has been revoked.")
        workspace_id = str(row["workspace_id"])
        raw_plan = str(row.get("plan_type", "pro")).lower().strip()
        plan_type = raw_plan if raw_plan in {p.value for p in PlanType} else PlanType.FREE.value
        api_key_cache.set(key_hash, workspace_id, plan_type)
        return workspace_id, plan_type

    # 3. Only the specific legacy development test key falls back in explicit local_dev unauth mode
    if is_unauth_dev_mode() and clean_key == "cau_test_uys3qV_HVuYQhAc8h2cB3fu7YFruoNALGjhunx2yuZs":
        api_key_cache.set(key_hash, DEFAULT_DEV_WORKSPACE_ID, "pro")
        return DEFAULT_DEV_WORKSPACE_ID, "pro"

    logger.warning(f"Unrecognized SDK API key attempt: {key_hash[:12]}...")
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API Key.")


# ============================================================================
# 3. SUPABASE USER JWT AUTHENTICATION (Control Plane / Dashboard)
# ============================================================================
DEFAULT_DEV_WORKSPACE_ID = "16571037-64cf-417a-90de-29f31cc461d2"
DEFAULT_DEV_USER_ID = "00000000-0000-0000-0000-000000000001"


async def verify_supabase_jwt(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme)
) -> str:
    """
    Validates Supabase-issued user JWTs using Asymmetric ECC/RSA Public Keys.
    Supports standard Authorization Headers AND query parameters (for EventSource SSE).
    Safely handles direct function calls where credentials evaluates to the raw Security dependency.
    """
    token = None
    if isinstance(credentials, HTTPAuthorizationCredentials) and credentials.credentials:
        token = credentials.credentials
    elif isinstance(credentials, str):
        token = credentials

    if not token and request is not None:
        auth_header = request.headers.get("authorization") or request.headers.get("Authorization") or ""
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        elif auth_header:
            token = auth_header.strip()

    if not token and request is not None:
        token = request.query_params.get("token")

    is_hybrid_dev = is_unauth_dev_mode()
    req_path = request.url.path if request is not None else ""
    is_dashboard_route = any(p in req_path for p in (
        "/v1/forensics", "/v1/telemetry", "/v1/analytics", "/v1/organization",
        "/v1/dashboard", "/v1/policy", "/v1/models", "/v1/integrations",
        "/v1/api-keys", "/v1/billing", "/v1/vault-gateway",
        "/api/v1/forensics", "/api/v1/telemetry", "/api/v1/analytics", "/api/v1/organization",
        "/api/v1/dashboard", "/api/v1/policy", "/api/v1/models", "/api/v1/integrations",
        "/api/v1/api-keys", "/api/v1/billing", "/api/v1/vault-gateway"
    ))

    if not token:
        if is_hybrid_dev and is_dashboard_route:
            logger.debug(f"[HYBRID_DEV] Granting dev access to default dev user for route: {req_path}")
            return DEFAULT_DEV_USER_ID
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials missing.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    try:
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        
        # FIXED: Removed HS256 to eliminate Asymmetric/Symmetric Key Confusion vulnerabilities
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256", "RS256"], 
            audience="authenticated",
            leeway=60
        )
        
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token payload missing subject.")
        return str(user_id)

    except jwt.ExpiredSignatureError:
        if is_hybrid_dev and is_dashboard_route:
            logger.info(f"[HYBRID_DEV] Expired JWT signature on {req_path}, allowing dev workspace access.")
            return DEFAULT_DEV_USER_ID
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired.")
    except jwt.PyJWKClientError as e:
        if is_hybrid_dev and is_dashboard_route:
            logger.warning(f"[HYBRID_DEV] JWKS Fetch Failure ({e}) on {req_path}, allowing dev workspace access.")
            return DEFAULT_DEV_USER_ID
        logger.error(f"JWKS Fetch Failure: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Identity provider unavailable.")
    except jwt.InvalidTokenError as e:
        if is_hybrid_dev and is_dashboard_route:
            logger.info(f"[HYBRID_DEV] Invalid JWT ({e}) on {req_path}, allowing dev workspace access.")
            return DEFAULT_DEV_USER_ID
        logger.warning(f"Invalid JWT: {e}")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature.")


# ============================================================================
# 4. WORKSPACE AUTHORIZATION GUARD (Anti-IDOR)
# ============================================================================
async def require_workspace_access(
    workspace_id: str,
    request: Request
) -> str:
    """
    Cryptographically ensures caller has verified access to the target workspace.
    Supports both Machine-to-Cloud SDK API Keys (X-API-Key / X-Causant-Api-Key)
    and User Dashboard JWT Bearer tokens.
    """
    is_hybrid_dev = is_unauth_dev_mode()
    if str(workspace_id).lower() in ("all", "*", "global"):
        if not is_hybrid_dev:
            await verify_supabase_jwt(request)
        return "all"

    ws_uuid = _safe_uuid_str(workspace_id)

    if not ws_uuid:
        if is_hybrid_dev:
            ws_uuid = DEFAULT_DEV_WORKSPACE_ID
        else:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed workspace UUID.")

    # In HYBRID_DEV mode, allow dev workspace access without requiring remote org member check
    if is_hybrid_dev:
        return ws_uuid

    # Check for SDK API Key first
    api_key = request.headers.get("x-causant-api-key") or request.headers.get("x-api-key")
    auth_header = request.headers.get("authorization", "")
    if not api_key and (auth_header.startswith("Bearer cau_") or auth_header.startswith("Bearer csnt_")):
        api_key = auth_header[7:].strip()

    if api_key:
        clean_key = api_key.strip()
        if clean_key.startswith("cau_live_") or clean_key.startswith("cau_test_") or clean_key.startswith("csnt_live_") or clean_key.startswith("csnt_test_"):
            key_hash = hash_api_key(clean_key)
            cached = api_key_cache.get(key_hash)
            if cached:
                key_ws, _ = cached
                if key_ws == ws_uuid:
                    return ws_uuid

            pool = get_pool()
            if pool:
                try:
                    async with pool.acquire(timeout=2.0) as p_conn:
                        row = await p_conn.fetchrow(
                            """
                            SELECT workspace_id, is_revoked 
                            FROM public.api_keys 
                            WHERE key_hash = $1
                            """,
                            key_hash
                        )
                        if row and not row["is_revoked"]:
                            if str(row["workspace_id"]) == ws_uuid:
                                api_key_cache.set(key_hash, ws_uuid, "pro")
                                return ws_uuid
                except Exception:
                    pass
            elif is_hybrid_dev:
                return ws_uuid
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="API key unauthorized for this workspace.")

    # Otherwise validate Supabase User JWT
    try:
        user_id = await verify_supabase_jwt(request)
    except HTTPException:
        if is_hybrid_dev and ws_uuid == DEFAULT_DEV_WORKSPACE_ID:
            return ws_uuid
        raise

    if is_hybrid_dev and (ws_uuid == DEFAULT_DEV_WORKSPACE_ID or user_id == DEFAULT_DEV_USER_ID):
        return ws_uuid

    if not is_hybrid_dev and user_id == DEFAULT_DEV_USER_ID:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Development user unauthorized in CONTROL_PLANE mode.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    u_uuid = _safe_uuid_str(user_id)
    if not u_uuid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed user UUID.")

    pool = get_pool()
    if pool:
        try:
            async with pool.acquire(timeout=2.0) as p_conn:
                is_authorized = await p_conn.fetchval(
                    """
                    SELECT EXISTS (
                        SELECT 1 
                        FROM public.organization_members om
                        JOIN public.workspaces w ON om.org_id = w.org_id
                        WHERE w.workspace_id = $1::uuid AND om.user_id = $2::uuid
                    );
                    """,
                    ws_uuid, u_uuid
                )
        except Exception:
            is_authorized = False
    elif is_hybrid_dev:
        return ws_uuid
    else:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database connection unavailable.")

    if not is_authorized:
        if is_hybrid_dev and ws_uuid == DEFAULT_DEV_WORKSPACE_ID:
            return ws_uuid
        logger.warning(f"[SECURITY ALERT] IDOR attempt blocked: User {user_id} -> Workspace {workspace_id}")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Unauthorized workspace access.")

    return ws_uuid