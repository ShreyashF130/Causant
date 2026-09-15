# apps/causant-cloud/src/api/v1/policy.py
import logging
import yaml
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, status
import asyncpg
from pydantic import ValidationError

from src.core.security import require_workspace_access
from src.core.database import get_db_conn
from src.schemas.policy_schemas import CausantYamlPolicy

logger = logging.getLogger("causant.cloud.policy")
router = APIRouter(prefix="/policies", tags=["BYOM Policy"])

MAX_POLICY_FILE_SIZE_BYTES = 128 * 1024  # 128 KB is more than enough for config files

def _parse_and_validate_yaml(content: bytes) -> CausantYamlPolicy:
    """Safely decodes and strictly validates YAML content against the Pydantic schema."""
    try:
        text = content.decode("utf-8")
        parsed = yaml.safe_load(text)
        
        if not isinstance(parsed, dict):
            raise ValueError("YAML root must be a mapping/dictionary.")
        
        # Pydantic takes over here. It will run all our strict regex/validators.
        return CausantYamlPolicy(**parsed)

    except yaml.YAMLError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid YAML syntax: {str(e)}"
        )
    except ValidationError as e:
        # Format Pydantic errors cleanly for the developer CLI
        errors = [f"{err['loc'][-1]}: {err['msg']}" for err in e.errors()]
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Security Policy Validation Failed:\n" + "\n".join(errors)
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Parse error: {str(e)}"
        )


@router.post("/{workspace_id}/upload")
async def upload_byom_policy(
    workspace_id: str,
    file: UploadFile = File(...),
    verified_workspace_id: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """
    Ingests the causant.yaml file, validates secrets are stripped, 
    checks Vault aliases, and persists to the database.
    """
    if not file.filename.endswith((".yaml", ".yml")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Policy file must be a .yaml file."
        )

    # 1. Memory Bomb Protection
    content = await file.read(MAX_POLICY_FILE_SIZE_BYTES + 1)
    if len(content) > MAX_POLICY_FILE_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Policy exceeds maximum size of {MAX_POLICY_FILE_SIZE_BYTES // 1024} KB."
        )

    # 2. Strict Pydantic Validation (Will crash if they hardcode keys or bypass aliases)
    validated_policy = _parse_and_validate_yaml(content)

    # 3. Fetch Organization Plan Type
    plan_type = await conn.fetchval(
        """
        SELECT o.plan_type 
        FROM workspaces w 
        JOIN organizations o ON w.org_id = o.org_id 
        WHERE w.workspace_id = $1
        """,
        verified_workspace_id
    )
    plan_type = (plan_type or "FREE").upper()

    # 4. THE MONOPOLY PAYWALL LOGIC
    # Check if they are trying to use a Vault alias on a Free plan
    if plan_type == "FREE" and validated_policy.models.agent_sentry != "default":
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=(
                "Bring Your Own Model (BYOM) is a Pro feature. "
                f"You attempted to link alias '{validated_policy.models.agent_sentry}'. "
                "Please upgrade your workspace to use custom Sentry models."
            )
        )
        
    # Free users are also locked to the default 0.85 threshold
    if plan_type == "FREE" and validated_policy.policies.threat_threshold != 0.85:
         raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Custom threat thresholds are a Pro feature. Must remain at 0.85 on Free."
        )

    # 5. Persist strictly validated JSON to Postgres
    await conn.execute(
        """
        INSERT INTO workspace_policies (workspace_id, policy_payload, updated_at)
        VALUES ($1, $2::jsonb, NOW())
        ON CONFLICT (workspace_id) 
        DO UPDATE SET policy_payload = $2::jsonb, updated_at = NOW()
        """,
        verified_workspace_id,
        validated_policy.model_dump_json()
    )

    return {
        "status": "policy_applied",
        "enforcement_mode": validated_policy.policies.default_enforcement_mode,
        "active_model": validated_policy.models.agent_sentry,
        "plan_type": plan_type
    }

# get_active_policy and reset_policy_to_default remain exactly the same.




@router.get("/{workspace_id}")
async def get_active_policy(
    workspace_id: str,
    verified_workspace_id: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Fetches the active YAML configuration for a workspace."""
    row = await conn.fetchrow(
        "SELECT policy_payload, updated_at FROM workspace_policies WHERE workspace_id = $1",
        verified_workspace_id
    )
    if not row:
        return {"status": "default_policy", "policy": None}

    return {
        "status": "custom_policy_active",
        "policy": row["policy_payload"],
        "updated_at": row["updated_at"]
    }



@router.delete("/{workspace_id}")
async def reset_policy_to_default(
    workspace_id: str,
    verified_workspace_id: str = Depends(require_workspace_access),
    conn: asyncpg.Connection = Depends(get_db_conn)
):
    """Deletes workspace overrides, reverting the workspace to global defaults."""
    await conn.execute(
        "DELETE FROM workspace_policies WHERE workspace_id = $1",
        verified_workspace_id
    )
    return {"status": "policy_reset_to_default", "workspace_id": verified_workspace_id}
