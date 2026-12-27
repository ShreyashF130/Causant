import os
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Literal, Optional

# Dynamically resolve the absolute path to the project root
# __file__ is src/core/config.py -> go up two directories to reach apps/causant-cloud
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ENV_PATH = os.path.join(PROJECT_ROOT, ".env")

class Settings(BaseSettings):
    CAUSANT_DEPLOYMENT_MODE: Literal["ENFORCER", "CONTROL_PLANE", "HYBRID_DEV"] = "HYBRID_DEV"
    CONTROL_PLANE_URL: str = "http://localhost:8000"
    CONTROL_PLANE_API_KEY: Optional[str] = None

    SUPABASE_DB_URL: Optional[str] = None
    SUPABASE_URL: Optional[str] = None  # Required for the JWKS ECC Public Key fetcher
    SUPABASE_SERVICE_ROLE_KEY: Optional[str] = None
    SUPABASE_ANON_KEY: Optional[str] = None
    
    PROJECT_NAME: str = "Causant Enterprise Gateway"
    API_V1_STR: str = "/v1"
    
    STRIPE_SECRET_KEY: Optional[str] = None
    STRIPE_WEBHOOK_SECRET: Optional[str] = None

    # Hardcode the absolute path so it never fails regardless of execution directory
    model_config = SettingsConfigDict(env_file=ENV_PATH, env_file_encoding="utf-8", extra="ignore")

@lru_cache()
def get_settings() -> Settings:
    s = Settings()
    env_mode = os.getenv("CAUSANT_ENV", "dev").strip().lower()
    if env_mode in ("prod", "production") and not os.getenv("CAUSANT_DEPLOYMENT_MODE"):
        s.CAUSANT_DEPLOYMENT_MODE = "CONTROL_PLANE"
    return s
