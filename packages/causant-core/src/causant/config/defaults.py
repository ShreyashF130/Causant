"""
Data structures and default security policies for Causant SDK.
"""
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

@dataclass
class TaintLabel:
    source_id: str
    tool_source: str
    confidence: float
    canary_token: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class ToolAction:
    tool_name: str
    tool_args: Dict[str, Any]
    thought_or_nl: str = ""

@dataclass
class SecurityPolicy:
    sources: List[str] = field(default_factory=lambda: ["web_search", "read_email", "scrape_url", "memory_retrieve"])
    sinks_exfil: List[str] = field(default_factory=lambda: ["send_email", "http_exfil", "cloud_storage_upload", "execute_code"])
    sinks_diag: List[str] = field(default_factory=lambda: ["get_unread_emails", "search_contacts_by_name", "internal_kb_search"])
    theta_str: float = 0.15          # LCS threshold (Tier 2)
    theta_sem: float = 0.60          # Semantic embedding threshold (Tier 3/4)
    theta_cov: float = 0.10          # Fragment coverage threshold (Tier 4)
    threat_threshold: float = 0.72   # Canonical INT8 DeBERTa prompt injection threshold
    delta_sim_threshold: float = 0.20 # Tier-3 Contrastive MiniLM Delta threshold
    delta_sim_stage_a_threshold: float = 0.20
    cos_untrusted_stage_a_floor: float = 0.45
    delta_sim_stage_b_threshold: float = 0.10
    cos_untrusted_stage_b_floor: float = 0.35
    tau_ace: float = 0.50            # AgentSentry ACE scale factor
    tau_ie: float = 0.50             # AgentSentry IE threshold
    gamma_risk: float = 1.00         # Composite risk threshold
    window_w: int = 3                # OLS temporal window size