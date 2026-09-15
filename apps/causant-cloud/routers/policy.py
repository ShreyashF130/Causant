import yaml
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from pydantic import BaseModel, ValidationError

router = APIRouter(prefix="/v1/policies", tags=["BYOM Policy"])

# 1. Strict Schema Validation for the 4 slots
class ModelConfig(BaseModel):
    provider: str
    path: str | None = None
    api_url: str | None = None
    model_name: str | None = None

class CausantYamlPolicy(BaseModel):
    injection_classifier: ModelConfig | None = None
    semantic_embedder: ModelConfig | None = None
    toxicity_guard: ModelConfig | None = None
    causal_llm: ModelConfig | None = None

@router.post("/{workspace_id}/upload")
async def upload_byom_policy(
    workspace_id: str, 
    file: UploadFile = File(...), 
    user_id: str = Depends(verify_supabase_jwt)
):
    """Parses and stores the enterprise YAML override configuration."""
    if not file.filename.endswith(('.yaml', '.yml')):
        raise HTTPException(400, "Must be a YAML file")
        
    content = await file.read()
    
    try:
        parsed_yaml = yaml.safe_load(content)
        # Validate the structure mapping to the 4 essential slots
        validated_policy = CausantYamlPolicy(**parsed_yaml.get("models", {}))
    except yaml.YAMLError:
        raise HTTPException(400, "Invalid YAML format")
    except ValidationError as e:
        raise HTTPException(400, f"Schema mismatch: {e}")

    # Write the validated policy to the database for this workspace
    # (Assuming a workspace_policies table exists in your schema)
    async with db_pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO workspace_policies (workspace_id, policy_payload)
            VALUES ($1, $2)
            ON CONFLICT (workspace_id) 
            DO UPDATE SET policy_payload = $2, updated_at = NOW()
            """,
            workspace_id, validated_policy.model_dump_json()
        )

    return {"status": "policy_applied", "slots_configured": validated_policy.model_dump(exclude_none=True)}