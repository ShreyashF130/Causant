import os
import yaml
import logging
from dataclasses import dataclass
from typing import Dict, Any, Optional

logger = logging.getLogger("CausantModelRouter")

# ==========================================
# 1. DEFAULT CONFIGURATIONS (The Fallback)
# ==========================================
DEFAULT_CONFIG = {
    "models": {
        "injection_classifier": {
            "provider": "local_onnx",
            "path": "./models/deberta-injection-onnx"
        },
        "semantic_embedder": {
            "provider": "local_onnx",
            "path": "./models/minilm-embedding-onnx"
        },
        "toxicity_guard": {
            "provider": "local_onnx",
            "path": "./models/distilbert-toxicity-onnx"
        },
        "causal_llm": {
            "provider": "gemini",
            "model_name": "gemini-2.5-flash",
            "api_key_env": "GEMINI_API_KEY"
        }
    }
}

@dataclass
class ModelEndpoint:
    provider: str
    path_or_model: str
    api_url: Optional[str] = None
    api_key: Optional[str] = None

# ==========================================
# 2. THE YAML PARSER & ROUTER
# ==========================================
class CausantModelFactory:
    def __init__(self, yaml_path: str = "causant.yaml"):
        self.yaml_path = yaml_path
        self.config = self._load_and_merge_yaml()
        
    def _load_and_merge_yaml(self) -> Dict[str, Any]:
        """Loads user YAML. If empty or missing, falls back to DEFAULT_CONFIG."""
        user_config = {}
        if os.path.exists(self.yaml_path):
            try:
                with open(self.yaml_path, 'r') as file:
                    user_config = yaml.safe_load(file) or {}
                logger.info(f"Loaded user BYOM configuration from {self.yaml_path}")
            except Exception as e:
                logger.error(f"Failed to parse YAML. Falling back to defaults. Error: {e}")
        else:
            logger.info("No causant.yaml found. Enforcing default local ONNX models.")

        # Merge user overrides into the default template
        final_config = DEFAULT_CONFIG.copy()
        if "models" in user_config:
            for key, user_settings in user_config["models"].items():
                if key in final_config["models"]:
                    final_config["models"][key].update(user_settings)
                    
        return final_config

    def get_model_config(self, slot_name: str) -> ModelEndpoint:
        """Retrieves the active configuration for a specific model slot."""
        if slot_name not in self.config["models"]:
            raise ValueError(f"Unknown model slot: {slot_name}")
            
        slot_data = self.config["models"][slot_name]
        
        # Resolve API keys from environment variables if specified
        api_key = None
        if "api_key_env" in slot_data:
            api_key = os.getenv(slot_data["api_key_env"])
            
        return ModelEndpoint(
            provider=slot_data.get("provider"),
            path_or_model=slot_data.get("path") or slot_data.get("model_name"),
            api_url=slot_data.get("api_url"),
            api_key=api_key
        )

# ==========================================
# 3. HOW TO INSTANTIATE IN YOUR ENGINE
# ==========================================
if __name__ == "__main__":
    # Simulate loading the system
    factory = CausantModelFactory("causant.yaml")
    
    # Example: Initializing the Injection Classifier
    inj_config = factory.get_model_config("injection_classifier")
    print(f"Injection Classifier Route -> Provider: {inj_config.provider}, Path: {inj_config.path_or_model}")
    
    # Example: Initializing the LLM
    llm_config = factory.get_model_config("causal_llm")
    print(f"Causal LLM Route -> Provider: {llm_config.provider}, Model: {llm_config.path_or_model}")