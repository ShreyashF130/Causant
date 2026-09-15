# # apps/causant-cloud/src/schemas/policy_schemas.py
# from pydantic import BaseModel, Field, field_validator
# from typing import Literal

# class PolicySettings(BaseModel):
#     default_enforcement_mode: Literal["OBSERVE", "SANITIZE", "BLOCK"]
#     threat_threshold: float = Field(default=0.85, ge=0.0, le=1.0)

# class TargetLLM(BaseModel):
#     provider: Literal["openai", "anthropic"]
#     api_key: str

#     @field_validator("api_key")
#     @classmethod
#     def prevent_hardcoded_keys(cls, v: str) -> str:
#         """
#         RUTHLESS SECURITY ENFORCEMENT: 
#         If a developer tries to push a hardcoded OpenAI key in the YAML, we crash the upload.
#         They MUST use interpolation: ${VAR_NAME}
#         """
#         if not (v.startswith("${") and v.endswith("}")):
#             raise ValueError(
#                 "SECURITY BREACH PREVENTED: You attempted to hardcode an API key in causant.yaml. "
#                 "You must use environment variable interpolation, e.g., ${OPENAI_API_KEY}"
#             )
#         return v

# class ModelConfig(BaseModel):
#     agent_sentry: str = Field(default="default")
#     neurotaint: str = Field(default="default")

#     @field_validator("agent_sentry")
#     @classmethod
#     def enforce_vault_aliases(cls, v: str) -> str:
#         """Ensures they are only using 'default' or a secure 'causant://' vault alias."""
#         if v != "default" and not v.startswith("causant://"):
#             raise ValueError(
#                 "Invalid model reference. You must use 'default' or a Vault alias "
#                 "starting with 'causant://' (e.g., causant://acme-corp/guard-v3)."
#             )
#         return v

# class TelemetryConfig(BaseModel):
#     environment: str

# class CausantYamlPolicy(BaseModel):
#     version: str
#     policies: PolicySettings
#     target_llm: TargetLLM
#     models: ModelConfig
#     telemetry: TelemetryConfig





from pydantic import BaseModel, Field, field_validator
from typing import Literal, Optional

class PolicySettings(BaseModel):
    default_enforcement_mode: Literal["OBSERVE", "SANITIZE", "BLOCK"] = "BLOCK"
    threat_threshold: float = Field(default=0.85, ge=0.0, le=1.0)

class SlotConfig(BaseModel):
    provider: Literal["local_onnx", "causant_vault", "direct_env"] = "local_onnx"
    alias: str = "default"
    threshold: Optional[float] = None
    temperature: Optional[float] = 0.0

    @field_validator("alias")
    @classmethod
    def validate_alias_prefix(cls, v: str) -> str:
        if v != "default" and not v.startswith("causant://"):
            raise ValueError("Custom model alias must start with 'causant://' or be 'default'.")
        return v

class MultiTierModelConfig(BaseModel):
    injection_classifier: SlotConfig = Field(default_factory=SlotConfig)
    semantic_embedder: SlotConfig = Field(default_factory=SlotConfig)
    dlp_guard: SlotConfig = Field(default_factory=SlotConfig)
    causal_llm: SlotConfig = Field(default_factory=SlotConfig)

class GovernanceConfig(BaseModel):
    sources: list[str] = Field(default_factory=list)
    sinks: list[str] = Field(default_factory=list)

class CausantYamlPolicy(BaseModel):
    version: str = "1.0"
    policies: PolicySettings
    governance: GovernanceConfig = Field(default_factory=GovernanceConfig)
    models: MultiTierModelConfig
    telemetry: dict = Field(default_factory=dict)