import os
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict

# Dynamically resolve the absolute path to the project root
# __file__ is src/core/config.py -> go up two directories to reach apps/causant-cloud
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ENV_PATH = os.path.join(PROJECT_ROOT, ".env")

class Settings(BaseSettings):
    SUPABASE_DB_URL: str
    SUPABASE_URL: str  # Required for the JWKS ECC Public Key fetcher
    
    PROJECT_NAME: str = "Causant Telemetry Gateway"
    API_V1_STR: str = "/v1"
    
    STRIPE_SECRET_KEY: str | None = None
    STRIPE_WEBHOOK_SECRET: str | None = None

    # Hardcode the absolute path so it never fails regardless of execution directory
    model_config = SettingsConfigDict(env_file=ENV_PATH, env_file_encoding="utf-8", extra="ignore")

@lru_cache()
def get_settings() -> Settings:
    return Settings()