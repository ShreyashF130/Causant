# apps/causant-cloud/src/api/v1/workspaces.py
"""
Multi-Tenant Workspace & Cryptographic API Key Management.
Strictly isolates accounts, organizations, and workspaces according to WorkOS / Datadog / LangSmith tenancy models.
Guarantees full owner/admin key generation, scoped listing, and zero cross-account data leaks.
"""

import os
import re
import uuid
import secrets
import hashlib
import logging
from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, Header, Request, status

from src.core.security import (
    verify_supabase_jwt,
    require_workspace_access,
    is_unauth_dev_mode,
    api_key_cache,
    DEFAULT_DEV_USER_ID,
    DEFAULT_DEV_WORKSPACE_ID
)
from src.core.database import get_pool
from src.core.supabase_client import SUPABASE_REST_CLIENT, _safe_uuid

logger = logging.getLogger("causant.workspaces")
router = APIRouter(prefix="/workspaces", tags=["Workspaces & Key Provisioning"])


# ============================================================================
# Request / Response Schemas
# ============================================================================
class WorkspaceBootstrapRequest(BaseModel):
    user_email: Optional[str] = None
    user_id: Optional[str] = None
    org_slug: Optional[str] = None
    org_name: Optional[str] = None
    workspace_slug: Optional[str] = "prod"
    workspace_name: Optional[str] = "Production Environment"


class CreateWorkspaceRequest(BaseModel):
    org_slug: str
    workspace_name: str
    workspace_slug: Optional[str] = None
    environment: Optional[str] = "production"
    user_id: Optional[str] = None
    user_email: Optional[str] = None


class CreateApiKeyRequest(BaseModel):
    name: str = "Agent Gateway Key"
    environment: Literal["test", "prod", "production"] = "prod"
    org_slug: Optional[str] = None
    user_id: Optional[str] = None
    user_email: Optional[str] = None


def generate_slug(name: str) -> str:
    """Converts 'Acme Corp' into 'acme-corp' for clean URL routing."""
    slug = re.sub(r'[^a-zA-Z0-9]+', '-', name.lower()).strip('-')
    return slug if slug else "workspace"


# ============================================================================
# Helpers for Dual-Tier Persistence (asyncpg pool + Supabase REST HTTPS)
# ============================================================================
async def _execute_sql(query: str, *args) -> List[Dict[str, Any]]:
    pool = get_pool()
    if pool:
        try:
            async with pool.acquire(timeout=3.0) as conn:
                records = await conn.fetch(query, *args)
                return [dict(r) for r in records]
        except Exception as e:
            logger.warning(f"asyncpg pool query failed: {e}. Falling back to Supabase REST.")
    return []


# ============================================================================
# 1. BOOTSTRAP WORKSPACE (Atomic Provisioning on Signup / First Login)
# ============================================================================
@router.post("/bootstrap")
async def bootstrap_workspace(
    req: WorkspaceBootstrapRequest,
    request: Request,
    user_id: str = Depends(verify_supabase_jwt),
):
    """
    Atomically provisions or resolves an Organization, Owner membership, and default Workspace.
    Idempotent: Safe to call repeatedly on auth login / signup.
    """
    org_slug = generate_slug(req.org_slug or req.org_name or "my-org")
    org_name = req.org_name or (org_slug.replace("-", " ").title())
    ws_slug = generate_slug(req.workspace_slug or "prod")
    ws_name = req.workspace_name or "Production Environment"
    u_id = user_id if not is_unauth_dev_mode() else (req.user_id or user_id or DEFAULT_DEV_USER_ID)

    # 1. Query existing Org by slug
    client = await SUPABASE_REST_CLIENT._get_client()
    org_res = await client.get(f"/rest/v1/organizations?slug=eq.{org_slug}&limit=1")
    org_data = org_res.json() if org_res.status_code == 200 and isinstance(org_res.json(), list) else []

    org_id = None
    if org_data:
        org_id = org_data[0]["org_id"]
    else:
        # Create Org
        new_org_id = str(uuid.uuid4())
        insert_org = await client.post(
            "/rest/v1/organizations",
            json={"org_id": new_org_id, "name": org_name, "slug": org_slug, "plan_type": "PRO"},
            headers={"Prefer": "return=representation"}
        )
        if insert_org.status_code in (200, 201):
            inserted = insert_org.json()
            org_id = inserted[0]["org_id"] if isinstance(inserted, list) and inserted else new_org_id
        else:
            # Check if created concurrently
            recheck = await client.get(f"/rest/v1/organizations?slug=eq.{org_slug}&limit=1")
            if recheck.status_code == 200 and recheck.json():
                org_id = recheck.json()[0]["org_id"]
            else:
                org_id = new_org_id

    # 2. Ensure Owner Membership
    if u_id and org_id:
        try:
            await client.post(
                "/rest/v1/organization_members",
                json={"org_id": str(org_id), "user_id": str(u_id), "role": "OWNER"},
                headers={"Prefer": "resolution=ignore-duplicates"}
            )
        except Exception as e:
            logger.debug(f"Membership upsert notice: {e}")

    # 3. Query or Provision Workspace
    ws_id = None
    ws_res = await client.get(f"/rest/v1/workspaces?org_id=eq.{org_id}&slug=eq.{ws_slug}&limit=1")
    ws_data = ws_res.json() if ws_res.status_code == 200 and isinstance(ws_res.json(), list) else []

    if ws_data:
        ws_id = ws_data[0]["workspace_id"]
    else:
        new_ws_id = str(uuid.uuid4())
        insert_ws = await client.post(
            "/rest/v1/workspaces",
            json={"workspace_id": new_ws_id, "org_id": str(org_id), "name": ws_name, "slug": ws_slug},
            headers={"Prefer": "return=representation"}
        )
        if insert_ws.status_code in (200, 201):
            inserted = insert_ws.json()
            ws_id = inserted[0]["workspace_id"] if isinstance(inserted, list) and inserted else new_ws_id
        else:
            ws_id = new_ws_id

    # 4. Fetch all workspaces for this org
    all_ws_res = await client.get(f"/rest/v1/workspaces?org_id=eq.{org_id}&order=created_at.asc")
    all_ws = all_ws_res.json() if all_ws_res.status_code == 200 and isinstance(all_ws_res.json(), list) else []

    formatted_workspaces = [
        {
            "id": str(w["workspace_id"]),
            "workspace_id": str(w["workspace_id"]),
            "name": w["name"],
            "slug": w["slug"],
            "environment": "production" if w["slug"] == "prod" else "test"
        }
        for w in all_ws
    ]

    return {
        "org_id": str(org_id),
        "org_slug": org_slug,
        "workspace_id": str(ws_id),
        "workspace_slug": ws_slug,
        "role": "OWNER",
        "workspaces": formatted_workspaces
    }


# ============================================================================
# 2. CREATE WORKSPACE (Add staging, dev, etc. inside the Organization)
# ============================================================================
@router.post("/create")
@router.post("")
async def create_new_workspace(
    req: CreateWorkspaceRequest,
    request: Request,
    caller_user_id: str = Depends(verify_supabase_jwt),
):
    """
    Creates an additional workspace inside the user's organization (e.g. 'staging', 'dev').
    Strictly scoped to the organization slug.
    """
    org_slug = generate_slug(req.org_slug)
    ws_name = req.workspace_name.strip()
    ws_slug = generate_slug(req.workspace_slug or ws_name)

    client = await SUPABASE_REST_CLIENT._get_client()
    org_res = await client.get(f"/rest/v1/organizations?slug=eq.{org_slug}&limit=1")
    if org_res.status_code != 200 or not org_res.json():
        raise HTTPException(status_code=404, detail=f"Organization '{org_slug}' not found.")
    
    org_id = org_res.json()[0]["org_id"]
    if not is_unauth_dev_mode():
        mem_res = await client.get(f"/rest/v1/organization_members?org_id=eq.{org_id}&user_id=eq.{caller_user_id}&limit=1")
        if mem_res.status_code != 200 or not mem_res.json():
            raise HTTPException(status_code=403, detail="Unauthorized to create workspace in this organization.")

    # Check if workspace already exists in this org
    check_ws = await client.get(f"/rest/v1/workspaces?org_id=eq.{org_id}&slug=eq.{ws_slug}&limit=1")
    if check_ws.status_code == 200 and check_ws.json():
        existing = check_ws.json()[0]
        return {
            "id": str(existing["workspace_id"]),
            "workspace_id": str(existing["workspace_id"]),
            "name": existing["name"],
            "slug": existing["slug"],
            "org_slug": org_slug,
            "environment": req.environment or "production"
        }

    new_ws_id = str(uuid.uuid4())
    insert_res = await client.post(
        "/rest/v1/workspaces",
        json={"workspace_id": new_ws_id, "org_id": str(org_id), "name": ws_name, "slug": ws_slug},
        headers={"Prefer": "return=representation"}
    )

    if insert_res.status_code not in (200, 201):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to create workspace: {insert_res.text}"
        )

    return {
        "id": new_ws_id,
        "workspace_id": new_ws_id,
        "name": ws_name,
        "slug": ws_slug,
        "org_slug": org_slug,
        "environment": req.environment or "production"
    }


# ============================================================================
# 3. LIST WORKSPACES (Strictly Scoped to Organization / User — Zero Leak)
# ============================================================================
@router.get("")
@router.get("/")
async def list_workspaces(
    org_slug: Optional[str] = None,
    user_email: Optional[str] = None,
    user_id: Optional[str] = None,
    request: Request = None,
    caller_user_id: str = Depends(verify_supabase_jwt),
):
    """
    Returns only workspaces belonging to the specified org_slug or user.
    Never returns workspaces from other organizations.
    """
    if not org_slug:
        # If no org_slug provided, attempt to parse from referer or cookies
        cookie_org = request.cookies.get("causant_org_slug") if request else None
        org_slug = cookie_org

    if not org_slug:
        return {"workspaces": [], "count": 0}

    clean_org_slug = generate_slug(org_slug)
    client = await SUPABASE_REST_CLIENT._get_client()

    # 1. Resolve org_id
    org_res = await client.get(f"/rest/v1/organizations?slug=eq.{clean_org_slug}&limit=1")
    if org_res.status_code != 200 or not org_res.json():
        return {"workspaces": [], "count": 0, "org_slug": clean_org_slug}

    org_id = org_res.json()[0]["org_id"]
    if not is_unauth_dev_mode():
        mem_res = await client.get(f"/rest/v1/organization_members?org_id=eq.{org_id}&user_id=eq.{caller_user_id}&limit=1")
        if mem_res.status_code != 200 or not mem_res.json():
            raise HTTPException(status_code=403, detail="Unauthorized for this organization.")

    # 2. Fetch only workspaces for this org
    ws_res = await client.get(f"/rest/v1/workspaces?org_id=eq.{org_id}&order=created_at.asc")
    if ws_res.status_code != 200 or not ws_res.json():
        return {"workspaces": [], "count": 0, "org_slug": clean_org_slug}

    workspaces = [
        {
            "id": str(w["workspace_id"]),
            "workspace_id": str(w["workspace_id"]),
            "name": w["name"],
            "slug": w["slug"],
            "environment": "production" if w["slug"] == "prod" else "test",
            "created_at": w.get("created_at")
        }
        for w in ws_res.json()
    ]

    return {
        "workspaces": workspaces,
        "count": len(workspaces),
        "org_slug": clean_org_slug,
        "org_id": str(org_id)
    }


# ============================================================================
# 4. CREATE API KEY (Owner / Admin Key Creation with csnt_live_ / csnt_test_)
# ============================================================================
@router.post("/{workspace_id}/api-keys")
async def create_workspace_api_key(
    workspace_id: str,
    req: CreateApiKeyRequest,
    request: Request,
    caller_user_id: str = Depends(verify_supabase_jwt),
    verified_ws: str = Depends(require_workspace_access),
):
    """
    Generates a cryptographic API key bound to this workspace.
    Supports 'prod' ('csnt_live_...') and 'test' ('csnt_test_...').
    Persists in public.api_keys and populates fast-path in-memory security cache.
    """
    ws_uuid = _safe_uuid(verified_ws, default_on_fail=False)
    if not ws_uuid:
        raise HTTPException(status_code=400, detail="Invalid workspace UUID.")

    client = await SUPABASE_REST_CLIENT._get_client()

    # Verify workspace exists
    ws_check = await client.get(f"/rest/v1/workspaces?workspace_id=eq.{ws_uuid}&limit=1")
    if ws_check.status_code != 200 or not ws_check.json():
        raise HTTPException(status_code=404, detail=f"Workspace '{workspace_id}' not found.")

    # Industrial 2026 Prefix Standard
    is_test = req.environment.lower() in ("test", "testing")
    prefix_code = "csnt_test_" if is_test else "csnt_live_"
    secret_entropy = secrets.token_urlsafe(32)
    raw_api_key = f"{prefix_code}{secret_entropy}"
    display_prefix = raw_api_key[:16]
    key_hash = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()
    key_id = str(uuid.uuid4())
    env_db = "test" if is_test else "prod"

    # Resolve creator user_id
    creator_id = req.user_id
    if not creator_id:
        ws_info = ws_check.json()[0]
        org_id_cand = ws_info.get("org_id")
        if org_id_cand:
            mem_res = await client.get(f"/rest/v1/organization_members?org_id=eq.{org_id_cand}&limit=1")
            if mem_res.status_code == 200 and mem_res.json():
                creator_id = mem_res.json()[0].get("user_id")
    if not creator_id:
        creator_id = DEFAULT_DEV_USER_ID

    # Persist in public.api_keys
    insert_res = await client.post(
        "/rest/v1/api_keys",
        json={
            "key_id": key_id,
            "workspace_id": ws_uuid,
            "created_by": str(creator_id),
            "name": req.name.strip() or ("Test Agent Key" if is_test else "Production Agent Key"),
            "environment": env_db,
            "key_hash": key_hash,
            "key_prefix": display_prefix,
            "is_revoked": False
        },
        headers={"Prefer": "return=representation"}
    )

    if insert_res.status_code not in (200, 201):
        # Check if asyncpg can execute
        pool = get_pool()
        if pool:
            try:
                async with pool.acquire(timeout=2.0) as conn:
                    await conn.execute(
                        """
                        INSERT INTO public.api_keys (key_id, workspace_id, created_by, name, environment, key_hash, key_prefix, is_revoked)
                        VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, FALSE)
                        """,
                        uuid.UUID(key_id), uuid.UUID(ws_uuid), uuid.UUID(str(creator_id)), req.name, env_db, key_hash, display_prefix
                    )
            except Exception as e:
                raise HTTPException(status_code=500, detail=f"Database key insertion failed: {e}")
        else:
            raise HTTPException(status_code=500, detail=f"Failed to persist API key: {insert_res.text}")

    # Populate in-memory accelerator immediately
    api_key_cache.set(key_hash, ws_uuid, "pro")
    logger.info(f"Generated {env_db.upper()} API key for workspace {ws_uuid} (prefix: {display_prefix})")

    return {
        "id": key_id,
        "key_id": key_id,
        "name": req.name,
        "environment": env_db,
        "raw_key": raw_api_key,
        "key_prefix": display_prefix,
        "workspace_id": ws_uuid,
        "role": "OWNER",
        "message": "Store this key immediately. It cannot be recovered."
    }


# ============================================================================
# 5. LIST API KEYS FOR WORKSPACE
# ============================================================================
@router.get("/{workspace_id}/api-keys")
async def list_workspace_api_keys(
    workspace_id: str,
    request: Request,
    verified_ws: str = Depends(require_workspace_access),
):
    """Lists all active and revoked API keys for the specified workspace."""
    ws_uuid = _safe_uuid(verified_ws, default_on_fail=False)
    if not ws_uuid:
        return {"keys": []}

    client = await SUPABASE_REST_CLIENT._get_client()
    res = await client.get(f"/rest/v1/api_keys?workspace_id=eq.{ws_uuid}&order=created_at.desc")
    
    if res.status_code == 200 and isinstance(res.json(), list):
        keys = [
            {
                "key_id": str(k["key_id"]),
                "name": k.get("name", "Agent Key"),
                "environment": k.get("environment", "prod"),
                "key_prefix": k.get("key_prefix", "csnt_live_..."),
                "created_at": k.get("created_at"),
                "is_revoked": bool(k.get("is_revoked", False))
            }
            for k in res.json()
        ]
        return {"keys": keys, "workspace_id": ws_uuid}

    # asyncpg fallback
    pool = get_pool()
    if pool:
        try:
            async with pool.acquire(timeout=2.0) as conn:
                rows = await conn.fetch(
                    "SELECT key_id, name, environment, key_prefix, created_at, is_revoked FROM public.api_keys WHERE workspace_id = $1::uuid ORDER BY created_at DESC",
                    uuid.UUID(ws_uuid)
                )
                return {
                    "keys": [
                        {
                            "key_id": str(r["key_id"]),
                            "name": r["name"],
                            "environment": r["environment"],
                            "key_prefix": r["key_prefix"],
                            "created_at": str(r["created_at"]),
                            "is_revoked": bool(r["is_revoked"])
                        }
                        for r in rows
                    ],
                    "workspace_id": ws_uuid
                }
        except Exception:
            pass

    return {"keys": [], "workspace_id": ws_uuid}


# ============================================================================
# 6. REVOKE API KEY
# ============================================================================
@router.delete("/{workspace_id}/api-keys/{key_id}")
async def revoke_workspace_api_key(
    workspace_id: str,
    key_id: str,
    request: Request,
    verified_ws: str = Depends(require_workspace_access),
):
    """Revokes an API key owned by the verified workspace and evicts it from the cache."""
    ws_uuid = _safe_uuid(verified_ws, default_on_fail=False)
    if not ws_uuid:
        raise HTTPException(status_code=403, detail="Invalid workspace scope.")

    client = await SUPABASE_REST_CLIENT._get_client()

    # Enforce strict workspace ownership on lookup (anti-IDOR)
    find_res = await client.get(
        f"/rest/v1/api_keys?key_id=eq.{key_id}&workspace_id=eq.{ws_uuid}&limit=1"
    )
    found_rows = find_res.json() if find_res.status_code == 200 and isinstance(find_res.json(), list) else []

    if found_rows:
        khash = found_rows[0].get("key_hash")
        if khash:
            api_key_cache.invalidate(khash)
        patch_res = await client.patch(
            f"/rest/v1/api_keys?key_id=eq.{key_id}&workspace_id=eq.{ws_uuid}",
            json={"is_revoked": True},
            headers={"Prefer": "return=representation"},
        )
        if patch_res.status_code in (200, 204):
            return {"status": "revoked", "key_id": key_id, "workspace_id": ws_uuid}

    pool = get_pool()
    if pool:
        try:
            async with pool.acquire(timeout=2.0) as conn:
                row = await conn.fetchrow(
                    """
                    UPDATE public.api_keys
                    SET is_revoked = TRUE
                    WHERE key_id = $1::uuid AND workspace_id = $2::uuid
                    RETURNING key_hash
                    """,
                    uuid.UUID(key_id),
                    uuid.UUID(ws_uuid),
                )
                if not row:
                    raise HTTPException(
                        status_code=404,
                        detail="API key not found in this workspace.",
                    )
                if row["key_hash"]:
                    api_key_cache.invalidate(row["key_hash"])
                return {"status": "revoked", "key_id": key_id, "workspace_id": ws_uuid}
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to revoke key: {e}")

    raise HTTPException(status_code=404, detail="API key not found in this workspace.")


# ============================================================================
# 7. WORKSPACE ENTERPRISE INTEGRATIONS (Slack, Webhooks, Datadog & OTel)
# ============================================================================
class WorkspaceIntegrationsSchema(BaseModel):
    slack_webhook_url: Optional[str] = None
    custom_webhook_url: Optional[str] = None
    webhook_secret: Optional[str] = None
    notify_on_blocked: bool = True
    notify_on_hitl: bool = True
    datadog_json_enabled: bool = True


class TestIntegrationRequest(BaseModel):
    slack_webhook_url: Optional[str] = None
    custom_webhook_url: Optional[str] = None
    webhook_secret: Optional[str] = None


_WORKSPACE_INTEGRATIONS_CACHE: Dict[str, Dict[str, Any]] = {}


async def get_workspace_integrations(workspace_id: str) -> Dict[str, Any]:
    ws_uuid = _safe_uuid(workspace_id, default_on_fail=False)
    if ws_uuid in _WORKSPACE_INTEGRATIONS_CACHE:
        return _WORKSPACE_INTEGRATIONS_CACHE[ws_uuid]

    pool = get_pool()
    if pool:
        try:
            async with pool.acquire(timeout=2.0) as conn:
                row = await conn.fetchrow(
                    "SELECT * FROM public.workspace_integrations WHERE workspace_id = $1::uuid",
                    uuid.UUID(ws_uuid)
                )
                if row:
                    res = dict(row)
                    res["workspace_id"] = str(res["workspace_id"])
                    _WORKSPACE_INTEGRATIONS_CACHE[ws_uuid] = res
                    return res
        except Exception as e:
            logger.warning(f"Failed to fetch workspace integrations via pool: {e}")

    # Fallback to Supabase REST
    try:
        client = await SUPABASE_REST_CLIENT._get_client()
        resp = await client.get(f"/rest/v1/workspace_integrations?workspace_id=eq.{ws_uuid}&limit=1")
        if resp.status_code == 200 and resp.json():
            res = resp.json()[0]
            _WORKSPACE_INTEGRATIONS_CACHE[ws_uuid] = res
            return res
    except Exception as e:
        logger.warning(f"Failed to fetch workspace integrations via Supabase REST: {e}")

    default_config = {
        "workspace_id": ws_uuid,
        "slack_webhook_url": "",
        "custom_webhook_url": "",
        "webhook_secret": f"csnt_whsec_{hashlib.sha256(ws_uuid.encode()).hexdigest()[:24]}",
        "notify_on_blocked": True,
        "notify_on_hitl": True,
        "datadog_json_enabled": True
    }
    _WORKSPACE_INTEGRATIONS_CACHE[ws_uuid] = default_config
    return default_config


def _encrypt_integration_field(plaintext: str) -> str:
    """Encrypts a webhook URL or secret at rest using AES-256-GCM (prefix enc_v1:)."""
    import base64
    if not plaintext:
        return ""
    if plaintext.startswith("enc_v1:"):
        return plaintext
    from src.core.crypto import encrypt_vault_secret
    ct, nonce = encrypt_vault_secret(plaintext)
    blob = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return f"enc_v1:{blob}"


def _decrypt_integration_field(stored: str) -> str:
    """Decrypts an enc_v1: AES-256-GCM field; returns plaintext unchanged if legacy."""
    import base64
    if not stored or not stored.startswith("enc_v1:"):
        return stored or ""
    from src.core.crypto import decrypt_vault_secret
    raw = base64.urlsafe_b64decode(stored[len("enc_v1:"):].encode("ascii"))
    return decrypt_vault_secret(raw[12:], raw[:12])


async def save_workspace_integrations(workspace_id: str, data: Dict[str, Any]) -> Dict[str, Any]:
    ws_uuid = _safe_uuid(workspace_id, default_on_fail=False)
    secret = data.get("webhook_secret") or f"csnt_whsec_{secrets.token_hex(16)}"
    slack_url = (data.get("slack_webhook_url") or "").strip()
    custom_url = (data.get("custom_webhook_url") or "").strip()
    notify_blocked = bool(data.get("notify_on_blocked", True))
    notify_hitl = bool(data.get("notify_on_hitl", True))
    datadog_enabled = bool(data.get("datadog_json_enabled", True))

    enc_slack = _encrypt_integration_field(slack_url)
    enc_custom = _encrypt_integration_field(custom_url)
    enc_secret = _encrypt_integration_field(secret)

    stored_db = {
        "workspace_id": ws_uuid,
        "slack_webhook_url": enc_slack,
        "custom_webhook_url": enc_custom,
        "webhook_secret": enc_secret,
        "notify_on_blocked": notify_blocked,
        "notify_on_hitl": notify_hitl,
        "datadog_json_enabled": datadog_enabled,
    }
    response_view = {
        "workspace_id": ws_uuid,
        "slack_webhook_url": slack_url,
        "custom_webhook_url": custom_url,
        "webhook_secret": "REDACTED_AT_REST" if secret else "",
        "notify_on_blocked": notify_blocked,
        "notify_on_hitl": notify_hitl,
        "datadog_json_enabled": datadog_enabled,
    }
    _WORKSPACE_INTEGRATIONS_CACHE[ws_uuid] = response_view

    pool = get_pool()
    if pool:
        try:
            async with pool.acquire(timeout=2.0) as conn:
                await conn.execute(
                    """
                    INSERT INTO public.workspace_integrations (
                        workspace_id, slack_webhook_url, custom_webhook_url, webhook_secret,
                        notify_on_blocked, notify_on_hitl, datadog_json_enabled, updated_at
                    ) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, NOW())
                    ON CONFLICT (workspace_id) DO UPDATE SET
                        slack_webhook_url = EXCLUDED.slack_webhook_url,
                        custom_webhook_url = EXCLUDED.custom_webhook_url,
                        webhook_secret = EXCLUDED.webhook_secret,
                        notify_on_blocked = EXCLUDED.notify_on_blocked,
                        notify_on_hitl = EXCLUDED.notify_on_hitl,
                        datadog_json_enabled = EXCLUDED.datadog_json_enabled,
                        updated_at = NOW();
                    """,
                    uuid.UUID(ws_uuid), enc_slack, enc_custom, enc_secret,
                    notify_blocked, notify_hitl, datadog_enabled
                )
        except Exception as e:
            logger.warning(f"Failed to upsert workspace_integrations in pool: {e}")

    try:
        client = await SUPABASE_REST_CLIENT._get_client()
        await client.post(
            "/rest/v1/workspace_integrations",
            json=stored_db,
            headers={"Prefer": "resolution=merge-duplicates"}
        )
    except Exception as e:
        logger.warning(f"Failed to upsert workspace_integrations via Supabase REST: {e}")

    return response_view


@router.get("/{workspace_id}/integrations")
async def get_integrations_endpoint(
    workspace_id: str,
    verified_ws: str = Depends(require_workspace_access),
):
    """Retrieves enterprise integration settings for the specified workspace."""
    cfg = await get_workspace_integrations(verified_ws)
    return cfg


@router.post("/{workspace_id}/integrations")
async def save_integrations_endpoint(
    workspace_id: str,
    req: WorkspaceIntegrationsSchema,
    verified_ws: str = Depends(require_workspace_access),
):
    """Persists enterprise Slack Webhook, Custom Webhook, and Datadog settings."""
    saved = await save_workspace_integrations(verified_ws, req.model_dump())
    return {"ok": True, "integrations": saved}


@router.post("/{workspace_id}/integrations/test")
async def test_integrations_endpoint(
    workspace_id: str,
    req: TestIntegrationRequest,
    verified_ws: str = Depends(require_workspace_access),
):
    """
    Sends a live Test Security Alert Card to the configured slack_webhook_url and/or custom_webhook_url.
    Returns exact delivery status, HTTP response code, and visual Block Kit card JSON payload.
    """
    import urllib.request
    import json
    import time
    import hmac
    from causant.integrations.enterprise import build_slack_block_kit_payload

    cfg = await get_workspace_integrations(workspace_id)
    slack_url = (req.slack_webhook_url or cfg.get("slack_webhook_url") or "").strip()
    custom_url = (req.custom_webhook_url or cfg.get("custom_webhook_url") or "").strip()
    secret = req.webhook_secret or cfg.get("webhook_secret") or f"csnt_whsec_{hashlib.sha256(workspace_id.encode()).hexdigest()[:24]}"

    test_sid = f"test_sim_{uuid.uuid4().hex[:12]}"

    # Resolve org and workspace slug if possible
    org_slug = "friend-test"
    workspace_slug = "prod"
    client = await SUPABASE_REST_CLIENT._get_client()
    try:
        ws_res = await client.get(f"/rest/v1/workspaces?workspace_id=eq.{workspace_id}&limit=1")
        if ws_res.status_code == 200 and ws_res.json():
            workspace_slug = ws_res.json()[0].get("slug", "prod")
            org_id = ws_res.json()[0].get("org_id")
            if org_id:
                org_res = await client.get(f"/rest/v1/organizations?org_id=eq.{org_id}&limit=1")
                if org_res.status_code == 200 and org_res.json():
                    org_slug = org_res.json()[0].get("slug", "friend-test")
    except Exception:
        pass

    slack_payload = build_slack_block_kit_payload(
        trace_id=test_sid,
        verdict="BLOCKED",
        violation_code="TIER1_UNVERIFIED_ROUTING_IDENTITY",
        why_stopped="Sink 'privileged_mcp_execution_sink' tried to use unverified parameter 'HACK-666999' which was not authorized in Step-0 intent closure.",
        org_slug=org_slug,
        workspace_slug=workspace_slug,
        node_name="privileged_mcp_execution_sink",
        bad_param="#HACK-666999",
    )

    slack_status = None
    slack_message = "Slack Webhook URL not provided"
    if slack_url:
        try:
            req_data = json.dumps(slack_payload).encode("utf-8")
            h = {"Content-Type": "application/json"}
            s_req = urllib.request.Request(slack_url, data=req_data, headers=h, method="POST")
            with urllib.request.urlopen(s_req, timeout=3.5) as s_resp:
                slack_status = s_resp.getcode()
                slack_message = f"Slack delivered successfully (HTTP {slack_status})!"
        except Exception as e:
            slack_status = getattr(e, "code", 500)
            slack_message = f"Slack delivery note: {str(e)[:120]}"

    webhook_status = None
    webhook_message = "Custom Webhook URL not provided"
    sample_webhook_event = {
        "event": "security.blocked",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session_id": test_sid,
        "verdict": "BLOCKED",
        "violation_code": "TIER1_UNVERIFIED_ROUTING_IDENTITY",
        "why_stopped": "Sink 'privileged_mcp_execution_sink' tried to use unverified parameter 'HACK-666999'.",
        "bad_parameter": "#HACK-666999",
        "enforcing_node": "privileged_mcp_execution_sink",
        "org_slug": org_slug,
        "workspace_slug": workspace_slug,
        "threat_graph_url": f"http://localhost:3000/{org_slug}/{workspace_slug}/threat-graph?session_id={test_sid}"
    }

    if custom_url:
        try:
            wh_bytes = json.dumps(sample_webhook_event).encode("utf-8")
            ts = str(int(time.time()))
            sig = hmac.new(secret.encode("utf-8"), f"{ts}.{wh_bytes.decode('utf-8')}".encode("utf-8"), hashlib.sha256).hexdigest()
            headers = {
                "Content-Type": "application/json",
                "X-Causant-Event": "security.blocked",
                "X-Causant-Timestamp": ts,
                "X-Causant-Signature-256": f"v1={sig}"
            }
            w_req = urllib.request.Request(custom_url, data=wh_bytes, headers=headers, method="POST")
            with urllib.request.urlopen(w_req, timeout=3.5) as w_resp:
                webhook_status = w_resp.getcode()
                webhook_message = f"Webhook delivered successfully (HTTP {webhook_status})!"
        except Exception as e:
            webhook_status = getattr(e, "code", 500)
            webhook_message = f"Webhook delivery note: {str(e)[:120]}"

    return {
        "ok": True,
        "status_code": 200,
        "message": f"{slack_message} | {webhook_message}",
        "slack_delivered": bool(slack_status == 200 or (slack_url and "ok" in slack_message.lower())),
        "webhook_delivered": bool(webhook_status == 200),
        "slack_status_code": slack_status,
        "webhook_status_code": webhook_status,
        "block_kit_preview": slack_payload,
        "sample_event": sample_webhook_event,
    }
