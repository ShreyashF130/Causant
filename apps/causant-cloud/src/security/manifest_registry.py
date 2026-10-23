# apps/causant-cloud/src/security/manifest_registry.py
"""
Re-export of ToolManifestRegistry for Causant Cloud.
"""
from causant.security.manifest_registry import ToolManifestRegistry, canonical_json_hash

__all__ = ["ToolManifestRegistry", "canonical_json_hash"]
