# apps/causant-cloud/src/core/security.py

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
from src.core.database import get_db_conn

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
    x_causant_api_key: Optional[str] = Header(None, alias="X-Causant-Api-Key"),
    auth_header: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    conn: asyncpg.Connection = Depends(get_db_conn)
) -> Tuple[str, str]:
    """
    Validates machine-to-cloud SDK keys.
    Returns: Tuple[workspace_id: str, plan_type: str] ('free', 'pro', 'enterprise')
    """
    raw_key = x_causant_api_key
    if not raw_key and auth_header and auth_header.credentials:
        raw_key = auth_header.credentials

    if not raw_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API Key. Provide via 'X-Causant-Api-Key' header or Bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    clean_key = raw_key.strip()
    if not (clean_key.startswith("cau_live_") or clean_key.startswith("cau_test_")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid key prefix. Keys must start with 'cau_live_' or 'cau_test_'."
        )

    key_hash = hash_api_key(clean_key)

    # Fast Path (In-Memory Cache)
    cached_result = api_key_cache.get(key_hash)
    if cached_result:
        return cached_result

    # Slow Path (PostgreSQL Auth Check)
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

    if not row:
        logger.warning(f"Unrecognized SDK API key attempt: {key_hash[:12]}...")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API Key.")
    
    if row["is_revoked"]:
        # Evict immediately if revoked key was somehow in cache
        api_key_cache.invalidate(key_hash)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="This API Key has been revoked.")

    workspace_id = str(row["workspace_id"])
    
    # Normalize plan type to match PlanType Enum strictly
    raw_plan = str(row["plan_type"]).lower().strip()
    plan_type = raw_plan if raw_plan in {p.value for p in PlanType} else PlanType.FREE.value

    api_key_cache.set(key_hash, workspace_id, plan_type)
    return workspace_id, plan_type


# ============================================================================
# 3. SUPABASE USER JWT AUTHENTICATION (Control Plane / Dashboard)
# ============================================================================
async def verify_supabase_jwt(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme)
) -> str:
    """
    Validates Supabase-issued user JWTs using Asymmetric ECC/RSA Public Keys.
    Supports standard Authorization Headers AND query parameters (for EventSource SSE).
    """
    token = credentials.credentials if credentials else None
    
    # Fallback to query parameter token if header is absent (for EventSource SSE streams)
    if not token:
        token = request.query_params.get("token")

    if not token:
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
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired.")
    except jwt.PyJWKClientError as e:
        logger.error(f"JWKS Fetch Failure: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Identity provider unavailable.")
    except jwt.InvalidTokenError as e:
        logger.warning(f"Invalid JWT: {e}")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature.")


# ============================================================================
# 4. WORKSPACE AUTHORIZATION GUARD (Anti-IDOR)
# ============================================================================
async def require_workspace_access(
    workspace_id: str,
    user_id: str = Depends(verify_supabase_jwt),
    conn: asyncpg.Connection = Depends(get_db_conn)
) -> str:
    """Cryptographically ensures a verified user belongs to the target workspace."""
    ws_uuid = _safe_uuid_str(workspace_id)
    u_uuid = _safe_uuid_str(user_id)

    if not ws_uuid or not u_uuid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed workspace or user UUID.")

    # FIXED: Explicit PostgreSQL ::uuid casting to prevent asyncpg DataTypeMismatch crashes
    is_authorized = await conn.fetchval(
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

    if not is_authorized:
        logger.warning(f"[SECURITY ALERT] IDOR attempt blocked: User {user_id} -> Workspace {workspace_id}")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Unauthorized workspace access.")

    return ws_uuid