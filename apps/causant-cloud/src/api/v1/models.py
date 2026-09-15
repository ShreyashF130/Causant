import logging
import re
from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, Field, SecretStr, ConfigDict, field_validator
import asyncpg
from typing import Literal, Optional, List, Dict, Any

from src.core.security import require_workspace_access, verify_causant_api_key
from src.core.database import get_db_conn
from src.core.crypto import encrypt_vault_secret, decrypt_vault_secret
from src.core.security_validation import validate_public_https_url  # Your SSRF guard
from dotenv import load_dotenv
load_dotenv()
logger = logging.getLogger("causant.cloud.vault")
router = APIRouter(prefix="/registry", tags=["Model Vault"])

# ===================================================================
# 1. STRICT REQUEST & RESPONSE SCHEMAS
# ===================================================================

class RegisterModelRequest(BaseModel):
    alias_name: str = Field(..., max_length=64)
    provider_type: Literal["cloud_s3", "huggingface", "local_path", "inference_endpoint"]
    location_uri: str = Field(..., max_length=256)
    # SECURITY: SecretStr prevents the token from EVER printing in logs or exceptions
    auth_secret: Optional[SecretStr] = None

    model_config = ConfigDict(extra="forbid")

    @field_validator("alias_name")
    @classmethod
    def prevent_path_traversal(cls, v: str) -> str:
        """Enforces a strict naming convention to prevent directory traversal injections."""
        if not re.match(r"^[a-zA-Z0-9_\-\./]+$", v):
            raise ValueError("Alias name contains invalid characters. Use alphanumeric, dashes, or slashes.")
        if "../" in v or "..\\" in v:
            raise ValueError("Path traversal attempt detected and blocked.")
        return v

    @field_validator("location_uri")
    @classmethod
    def prevent_ssrf(cls, v: str, info: Any) -> str:
        """Enforces SSRF checks on remote endpoints."""
        if info.data.get("provider_type") == "inference_endpoint":
            # Uses your existing SSRF validator to block AWS/GCP metadata endpoints (169.254.x.x)
            return validate_public_https_url(v)
        return v

class RegisterModelResponse(BaseModel):
    status: str
    alias: str

class ModelListEntry(BaseModel):
    alias_name: str
    provider_type: str

class ModelListResponse(BaseModel):
    models: List[ModelListEntry]

class VaultResolutionResponse(BaseModel):
    action: str
    repo_id: Optional[str] = None
    url: Optional[str] = None
    endpoint: Optional[str] = None
    path: Optional[str] = None
    format: Optional[str] = None
    # Use standard dict for headers, Pydantic handles JSON serialization
    headers: Optional[Dict[str, str]] = None 
    hf_token: Optional[str] = None

# ===================================================================
# 2. DASHBOARD UI: REGISTER MODEL (Control Plane)
# ===================================================================
@router.post("/{workspace_id}", response_model=RegisterModelResponse)
async def register_model(
    request: Request,
    workspace_id: str,
    payload: RegisterModelRequest,
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Encrypts credentials and registers the custom model alias."""
    encrypted_secret = None
    nonce = None

    if payload.auth_secret:
        # Extract the raw string from SecretStr explicitly for encryption
        encrypted_secret, nonce = encrypt_vault_secret(payload.auth_secret.get_secret_value())

    try:
        await conn.execute(
            """
            INSERT INTO public.model_registry 
            (workspace_id, alias_name, provider_type, location_uri, encrypted_secret, crypto_nonce)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (workspace_id, alias_name) DO UPDATE 
            SET location_uri = $4, provider_type = $3, 
                encrypted_secret = $5, crypto_nonce = $6, updated_at = NOW()
            """,
            verified_ws, payload.alias_name, payload.provider_type, payload.location_uri, encrypted_secret, nonce
        )
        
        # Enterprise Audit Trail
        logger.info(f"[AUDIT] Workspace {verified_ws} updated vault credential for model alias '{payload.alias_name}' via IP: {request.client.host}")
        
        return RegisterModelResponse(status="vaulted", alias=f"causant://{payload.alias_name}")
        
    except asyncpg.PostgresError as e:
        logger.error(f"Database error during vault registration: {e}")
        raise HTTPException(status_code=500, detail="Failed to secure credentials in the vault.")

# ===================================================================
# 3. DASHBOARD UI: FETCH FOR YAML GENERATOR
# ===================================================================
@router.get("/{workspace_id}", response_model=ModelListResponse)
async def list_workspace_models(
    workspace_id: str,
    verified_ws: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Returns the aliases for the Next.js UI. Excludes cryptographic columns natively."""
    records = await conn.fetch(
        "SELECT alias_name, provider_type FROM public.model_registry WHERE workspace_id = $1 ORDER BY created_at DESC",
        verified_ws
    )
    return ModelListResponse(models=[dict(r) for r in records])

# ===================================================================
# 4. SDK RESOLUTION: JUST-IN-TIME DECRYPTION (Data Plane)
# ===================================================================
@router.get("/resolve/{alias_name:path}", response_model=VaultResolutionResponse)
async def sdk_resolve_model(
    request: Request,
    alias_name: str,
    # FIXED: Type definition now perfectly matches verify_causant_api_key's return tuple
    auth_data: tuple[str, str] = Depends(verify_causant_api_key), 
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Called by the Python SDK. Decrypts credentials into RAM just-in-time
    and provisions TLS-secured access.
    """
    sdk_workspace_id, plan_type = auth_data

    # 1. Enforce Monopoly Tiering (BYOM requires Pro/Enterprise)
    if plan_type.upper() == "FREE":
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Bring Your Own Model (BYOM) resolution requires a Pro or Enterprise workspace."
        )

    record = await conn.fetchrow(
        """
        SELECT provider_type, location_uri, encrypted_secret, crypto_nonce 
        FROM public.model_registry 
        WHERE workspace_id = $1 AND alias_name = $2
        """,
        sdk_workspace_id, alias_name
    )

    if not record:
        raise HTTPException(status_code=404, detail="Model alias not found or unauthorized.")

    # 2. Secure Decryption Handling
    raw_secret = None
    if record["encrypted_secret"] and record["crypto_nonce"]:
        try:
            raw_secret = decrypt_vault_secret(record["encrypted_secret"], record["crypto_nonce"])
        except Exception as e:
            # Shield internal cryptography errors from leaking out
            logger.critical(f"Decryption failure on workspace {sdk_workspace_id}, alias {alias_name}: {e}")
            raise HTTPException(
                status_code=500, 
                detail="Vault decryption failed. Master key mismatch or data corruption."
            )

    # 3. Generate Forensics Access Log (CRITICAL for SOC 2 compliance)
    logger.info(f"[AUDIT] JIT Decryption triggered for Workspace {sdk_workspace_id}, Model {alias_name}. Origin IP: {request.client.host}")

    provider = record["provider_type"]
    uri = record["location_uri"]

    # 4. Typed Output Formatting
    if provider == "huggingface":
        return VaultResolutionResponse(action="hf_hub_download", repo_id=uri, hf_token=raw_secret)
        
    elif provider == "cloud_s3":
        # TODO: In production, instantiate boto3 client here and generate an actual 5-min presigned URL
        presigned_mock = f"https://s3.amazonaws.com/{uri}?sig=valid_for_5_mins" 
        return VaultResolutionResponse(action="download", url=presigned_mock, format="onnx")
        
    elif provider == "inference_endpoint":
        headers = {"Authorization": f"Bearer {raw_secret}"} if raw_secret else {}
        return VaultResolutionResponse(action="remote_inference", endpoint=uri, headers=headers)
        
    elif provider == "local_path":
        return VaultResolutionResponse(action="load_local", path=uri)
    
    raise HTTPException(status_code=500, detail="Unknown provider configuration.")