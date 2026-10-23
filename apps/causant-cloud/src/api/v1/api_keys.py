import secrets
import hashlib
from fastapi import APIRouter, Depends, HTTPException, status
import asyncpg
from pydantic import BaseModel
from typing import Literal, Optional
from fastapi import Request

# Import the ACTUAL dependencies from your security engine
from src.core.security import require_workspace_access, verify_supabase_jwt
from src.core.database import get_db_conn

router = APIRouter(prefix="/api-keys", tags=["Access Management"])

class CreateKeyRequest(BaseModel):
    name: str = "Agent Gateway Key"
    environment: Literal["test", "prod"] = "prod"
    workspace_id: Optional[str] = None

@router.post("")
@router.post("/")
async def generate_api_key_root(
    request: CreateKeyRequest,
    req: Request,
    user_id: str = Depends(verify_supabase_jwt),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Direct key generation for the Onboarding Wizard without manual URL path parameter."""
    ws_id = request.workspace_id or req.headers.get("x-causant-workspace-id")
    if not ws_id:
        ws_id = await conn.fetchval(
            """
            SELECT w.workspace_id FROM public.workspaces w
            JOIN public.organization_members om ON om.org_id = w.org_id
            WHERE om.user_id = $1::uuid
            ORDER BY w.created_at ASC LIMIT 1
            """,
            user_id
        )
    if not ws_id:
        # Fallback to any workspace in system if local dev
        ws_id = await conn.fetchval("SELECT workspace_id FROM public.workspaces LIMIT 1")
    if not ws_id:
        raise HTTPException(status_code=400, detail="No workspace found. Please create a workspace first.")
    
    return await generate_api_key(
        workspace_id=str(ws_id),
        request=request,
        user_id=user_id,
        verified_ws=str(ws_id),
        conn=conn
    )

@router.post("/{workspace_id}")
async def generate_api_key(
    workspace_id: str,
    request: CreateKeyRequest,
    # 1. Authenticate user via Supabase JWT
    user_id: str = Depends(verify_supabase_jwt),
    # 2. Verify they actually belong to this workspace (Anti-IDOR)
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    # 3. STRICT RBAC ENFORCEMENT
    # Query the user's role for this specific organization
    user_role = await conn.fetchval(
        """
        SELECT om.role 
        FROM organization_members om
        JOIN workspaces w ON om.org_id = w.org_id
        WHERE w.workspace_id = $1 AND om.user_id = $2
        """,
        verified_ws, user_id
    )

    if not user_role or str(user_role).upper() not in ["OWNER", "ADMIN"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC Violation: Only workspace Admins or Owners can generate API keys."
        )

    # 4. Industrial Prefixing (Stripe Standard)
    secret_entropy = secrets.token_urlsafe(32)
    prefix_code = "live" if request.environment == "prod" else "test"
    raw_api_key = f"cau_{prefix_code}_{secret_entropy}"
    
    # Prefix for UI display (e.g., cau_live_abc123...)
    display_prefix = raw_api_key[:16]
    key_hash = hashlib.sha256(raw_api_key.encode()).hexdigest()

    # 5. Database Insertion
    key_id = await conn.fetchval(
        """
        INSERT INTO public.api_keys 
        (workspace_id, created_by, name, environment, key_hash, key_prefix)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING key_id
        """,
        verified_ws,
        user_id,
        request.name,
        request.environment,
        key_hash,
        display_prefix
    )

    return {
        "key_id": key_id,
        "raw_key": raw_api_key,
        "message": "Store this key immediately. It cannot be recovered."
    }

@router.get("/{workspace_id}")
async def list_api_keys(
    workspace_id: str,
    # No user_id needed here, require_workspace_access handles the IDOR check implicitly
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Lists active keys for the dashboard. Viewers can see this, but cannot create."""
    keys = await conn.fetch(
        """
        SELECT key_id, name, environment, key_prefix, created_at, is_revoked 
        FROM public.api_keys 
        WHERE workspace_id = $1
        ORDER BY created_at DESC
        """,
        verified_ws
    )
    return {"keys": [dict(k) for k in keys]}

@router.delete("/{workspace_id}/{key_id}")
async def revoke_api_key(
    workspace_id: str,
    key_id: str,
    user_id: str = Depends(verify_supabase_jwt),
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Revokes a compromised key immediately. RBAC protected."""
    user_role = await conn.fetchval(
        """
        SELECT om.role FROM organization_members om
        JOIN workspaces w ON om.org_id = w.org_id
        WHERE w.workspace_id = $1 AND om.user_id = $2
        """,
        verified_ws, user_id
    )

    if not user_role or str(user_role).upper() not in ["OWNER", "ADMIN"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RBAC Violation: Only Admins can revoke keys."
        )

    await conn.execute(
        "UPDATE public.api_keys SET is_revoked = TRUE WHERE key_id = $1 AND workspace_id = $2",
        key_id, verified_ws
    )
    return {"status": "revoked"}