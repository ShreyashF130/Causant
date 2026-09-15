# import hashlib
# import json
# from fastapi import APIRouter, Depends, HTTPException, status
# from pydantic import BaseModel, Field, HttpUrl
# import asyncpg

# from src.core.security import require_workspace_access, verify_supabase_jwt
# from src.core.database import get_db_conn
# from src.core.crypto import encrypt_vault_secret

# router = APIRouter(prefix="/vault", tags=["Model Vault & Gateways"])

# class RegisterGatewayModelRequest(BaseModel):
#     model_alias: str = Field(..., max_length=64, pattern=r"^[a-zA-Z0-9_\-]+$")
#     target_url: str = Field(..., max_length=256)
#     api_key: str = Field(..., max_length=512)

# class RegisterGatewayModelResponse(BaseModel):
#     status: str
#     model_alias: str
#     vault_uri: str
#     checksum: str

# @router.post("/{workspace_id}/register", response_model=RegisterGatewayModelResponse)
# async def register_gateway_model(
#     workspace_id: str,
#     payload: RegisterGatewayModelRequest,
#     user_id: str = Depends(verify_supabase_jwt),
#     verified_ws: str = Depends(require_workspace_access),
#     conn: asyncpg.Connection = Depends(get_db_conn)
# ):
#     """
#     Encrypts private model keys into Postgres and registers a causant:// alias.
#     Enforces the Pro/Enterprise paywall for custom models.
#     """
#     # 1. Enforce Plan Tier Limits
#     plan_type = await conn.fetchval(
#         """
#         SELECT o.plan_type 
#         FROM workspaces w 
#         JOIN organizations o ON w.org_id = o.org_id 
#         WHERE w.workspace_id = $1
#         """,
#         verified_ws
#     )
    
#     if (plan_type or "FREE").upper() == "FREE":
#         raise HTTPException(
#             status_code=status.HTTP_402_PAYMENT_REQUIRED,
#             detail="Custom cloud model aliases (BYOM) are a PRO feature. Upgrade to register private endpoints."
#         )

#     # 2. Encrypt the Private API Key with AES-256-GCM
#     encrypted_bytes, nonce_bytes = encrypt_vault_secret(payload.api_key)
#     encrypted_blob = f"{nonce_bytes.hex()}:{encrypted_bytes.hex()}"

#     # 3. Compute Configuration Checksum
#     raw_config_string = f"{verified_ws}:{payload.model_alias}:{payload.target_url}"
#     yaml_checksum = hashlib.sha256(raw_config_string.encode()).hexdigest()

#     # 4. Upsert into agent_gateways
#     await conn.execute(
#         """
#         INSERT INTO public.agent_gateways 
#         (workspace_id, yaml_checksum, model_alias, target_url, encrypted_api_key, created_at)
#         VALUES ($1, $2, $3, $4, $5, NOW())
#         ON CONFLICT (workspace_id, model_alias) 
#         DO UPDATE SET 
#             target_url = $4,
#             encrypted_api_key = $5,
#             yaml_checksum = $2,
#             created_at = NOW()
#         """,
#         verified_ws, yaml_checksum, payload.model_alias, payload.target_url, encrypted_blob
#     )

#     return RegisterGatewayModelResponse(
#         status="vaulted_and_registered",
#         model_alias=payload.model_alias,
#         vault_uri=f"causant://{payload.model_alias}",
#         checksum=yaml_checksum[:12]
#     )

















# apps/causant-cloud/src/api/v1/vault_gateway.py

import logging
from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, Field
import asyncpg

from src.core.security import require_workspace_access, verify_supabase_jwt, verify_causant_api_key
from src.core.database import get_db_conn
from src.core.crypto import encrypt_vault_secret, decrypt_vault_secret

logger = logging.getLogger("causant.vault")
router = APIRouter(prefix="/vault", tags=["Model Vault"])

class RegisterVaultModelRequest(BaseModel):
    model_alias: str = Field(..., max_length=64, pattern=r"^[a-zA-Z0-9_\-]+$")
    target_url: str = Field(..., max_length=256)
    api_key: str = Field(..., max_length=512)

@router.post("/{workspace_id}/register")
async def register_vault_model(
    workspace_id: str,
    payload: RegisterVaultModelRequest,
    user_id: str = Depends(verify_supabase_jwt),
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Encrypts model credentials into PostgreSQL using AES-256-GCM.
    Enforces the Pro/Enterprise subscription tier.
    """
    # 1. Enforce Subscription Boundary
    plan_type = await conn.fetchval(
        """
        SELECT o.plan_type 
        FROM workspaces w 
        JOIN organizations o ON w.org_id = o.org_id 
        WHERE w.workspace_id = $1
        """,
        verified_ws
    )

    if (plan_type or "FREE").upper() == "FREE":
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Bring Your Own Model (BYOM) Vault is a PRO feature. Upgrade to configure custom endpoints."
        )

    # 2. Encrypt Credentials
    encrypted_bytes, nonce_bytes = encrypt_vault_secret(payload.api_key)

    # 3. Secure Database Upsert
    await conn.execute(
        """
        INSERT INTO public.model_registry 
        (workspace_id, alias_name, provider_type, location_uri, encrypted_secret, crypto_nonce, updated_at)
        VALUES ($1, $2, 'inference_endpoint', $3, $4, $5, NOW())
        ON CONFLICT (workspace_id, alias_name) 
        DO UPDATE SET 
            location_uri = $3,
            encrypted_secret = $4,
            crypto_nonce = $5,
            updated_at = NOW();
        """,
        verified_ws, payload.model_alias, payload.target_url, encrypted_bytes, nonce_bytes
    )

    return {
        "status": "vaulted",
        "model_alias": payload.model_alias,
        "vault_uri": f"causant://{payload.model_alias}"
    }

@router.get("/resolve/{alias_name}")
async def resolve_vault_model(
    alias_name: str,
    auth_data: tuple[str, str] = Depends(verify_causant_api_key),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Called by CausantClient SDK for JIT token resolution.
    Decrypts token in memory and returns authenticated headers.
    """
    sdk_workspace_id, plan_type = auth_data

    if plan_type.upper() == "FREE":
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Custom model resolution requires an active Pro subscription."
        )

    record = await conn.fetchrow(
        """
        SELECT location_uri, encrypted_secret, crypto_nonce 
        FROM public.model_registry 
        WHERE workspace_id = $1::uuid AND alias_name = $2
        """,
        sdk_workspace_id, alias_name
    )

    if not record:
        raise HTTPException(status_code=404, detail="Model alias not found in workspace vault.")

    raw_token = decrypt_vault_secret(record["encrypted_secret"], record["crypto_nonce"])

    return {
        "endpoint": record["location_uri"],
        "headers": {
            "Authorization": f"Bearer {raw_token}",
            "Content-Type": "application/json"
        }
    }