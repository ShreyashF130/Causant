import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, HttpUrl
import asyncpg
from typing import Optional, Dict, Any

from src.core.security import verify_supabase_jwt, require_workspace_access
from src.core.database import get_db_conn
from src.core.crypto import encrypt_vault_secret
from src.api.v1.workspaces import (
    WorkspaceIntegrationsSchema,
    TestIntegrationRequest,
    get_workspace_integrations,
    save_workspace_integrations,
    test_integrations_endpoint,
)

router = APIRouter(prefix="/integrations", tags=["Integrations"])


@router.get("/{workspace_id}")
async def get_workspace_integrations_alias(
    workspace_id: str,
    verified_ws: str = Depends(require_workspace_access),
):
    return await get_workspace_integrations(verified_ws)


@router.post("/{workspace_id}")
async def save_workspace_integrations_alias(
    workspace_id: str,
    req: WorkspaceIntegrationsSchema,
    verified_ws: str = Depends(require_workspace_access),
):
    saved = await save_workspace_integrations(verified_ws, req.model_dump())
    return {"ok": True, "integrations": saved}


@router.post("/{workspace_id}/test")
async def test_workspace_integrations_alias(
    workspace_id: str,
    req: TestIntegrationRequest,
    verified_ws: str = Depends(require_workspace_access),
):
    return await test_integrations_endpoint(verified_ws, req)

class SplunkConfigSchema(BaseModel):
    splunk_hec_url: str
    splunk_hec_token: str
    is_enabled: bool = True

@router.post("/{workspace_id}/splunk")
async def save_splunk_integration(
    workspace_id: str,
    config: SplunkConfigSchema,
    # 1. FIX: Cryptographically enforce that this user actually owns this workspace
    verified_ws: str = Depends(require_workspace_access), 
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Validates and securely vaults enterprise Splunk HEC credentials."""
    
    test_payload = {
        "event": {"action": "PING_TEST", "message": "Causant SIEM verification ping."},
        "sourcetype": "causant_verification"
    }
    
    headers = {
        "Authorization": f"Splunk {config.splunk_hec_token}",
        "Content-Type": "application/json"
    }

    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(config.splunk_hec_url, json=test_payload, headers=headers)
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Splunk rejected the token. Verify your URL and Token."
                )
    except httpx.RequestError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unable to reach Splunk HEC URL. Check your firewall rules."
        )

    # 2. FIX: Encrypt the Splunk Token before it touches the database
    encrypted_bytes, nonce_bytes = encrypt_vault_secret(config.splunk_hec_token)

    # 3. Secure Database Upsert
    await conn.execute(
        """
        INSERT INTO workspace_integrations 
        (workspace_id, splunk_hec_url, encrypted_splunk_token, splunk_crypto_nonce, is_splunk_enabled, updated_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        ON CONFLICT (workspace_id) 
        DO UPDATE SET 
            splunk_hec_url = $2,
            encrypted_splunk_token = $3,
            splunk_crypto_nonce = $4,
            is_splunk_enabled = $5,
            updated_at = NOW();
        """,
        verified_ws, 
        config.splunk_hec_url, 
        encrypted_bytes, 
        nonce_bytes, 
        config.is_enabled
    )

    return {"status": "splunk_integration_verified_and_saved"}