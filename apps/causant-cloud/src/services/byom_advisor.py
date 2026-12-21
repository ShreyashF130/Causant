"""
Safe Enterprise BYOM (Bring Your Own Model) Advisor for Causant Cloud.

Supports customer-owned VPC endpoints (OpenAI-compatible, Azure OpenAI, Vertex AI, Bedrock)
using AES-256-GCM encrypted credentials stored via `vault_gateway.py` (`model_registry`).

STRICT ARCHITECTURAL GUARDRAILS:
1. NEVER invoked in the synchronous Tier-0 / Tier-1 deterministic PDP hot path.
2. Used ONLY for:
   - Offline Shadow Policy Drafting & EU AI Act Art. 12/14 Incident Narratives.
   - Opt-In Isolated Tier-2 Escalation Verifier (stateless, tool-less, zero conversation
     history — receives ONLY `{user_turn_goal, tool_diff, origin_excerpt}` as strict JSON).
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional

import asyncpg
import httpx

from src.core.crypto import decrypt_vault_secret

logger = logging.getLogger("causant.cloud.byom_advisor")


class BYOMHotPathProhibitedError(RuntimeError):
    """Raised if any caller attempts to invoke BYOM LLM on the Tier-0/Tier-1 PDP hot path."""


def _guard_off_pdp_hot_path(tier: str = "OFFLINE") -> None:
    if str(tier).upper() in ("TIER0", "TIER1", "PDP_HOT_PATH") or os.getenv("CAUSANT_PDP_HOT_PATH") == "1":
        raise BYOMHotPathProhibitedError(
            "BYOM LLM calls are strictly prohibited inside the synchronous Tier-0/Tier-1 deterministic PDP hot path."
        )


async def resolve_vaulted_endpoint(
    conn: asyncpg.Connection,
    workspace_id: str,
    model_alias: str,
) -> Dict[str, Any]:
    """Resolves and decrypts a workspace's BYOM endpoint from `model_registry`."""
    row = await conn.fetchrow(
        """
        SELECT location_uri, encrypted_secret, crypto_nonce, provider_type
        FROM public.model_registry
        WHERE workspace_id = $1::uuid AND alias_name = $2
        """,
        workspace_id,
        model_alias,
    )
    if not row:
        raise ValueError(f"Vaulted BYOM alias '{model_alias}' not found for workspace '{workspace_id}'.")

    api_key = decrypt_vault_secret(row["encrypted_secret"], row["crypto_nonce"])
    return {
        "endpoint": row["location_uri"],
        "api_key": api_key,
        "provider_type": row["provider_type"] or "openai_compatible",
    }


async def _call_openai_compatible_json(
    endpoint: str,
    api_key: str,
    system_prompt: str,
    user_payload: Dict[str, Any],
    *,
    model: str = "gpt-4o-mini",
    timeout_s: float = 15.0,
) -> Dict[str, Any]:
    """Stateless, tool-less JSON-only completion against a customer VPC endpoint."""
    url = endpoint.rstrip("/")
    if not url.endswith("/chat/completions"):
        url = f"{url}/v1/chat/completions" if not url.endswith("/v1") else f"{url}/chat/completions"

    body = {
        "model": model,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        # Tool-less isolation: no tools or function schemas are ever supplied
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ],
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=timeout_s) as client:
        resp = await client.post(url, json=body, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        return json.loads(content)


class BYOMAdvisorService:
    """Offline policy drafting, EU AI Act incident narratives, and isolated Tier-2 verifier."""

    def __init__(self, conn: Optional[asyncpg.Connection] = None):
        self.conn = conn

    async def draft_shadow_policy(
        self,
        workspace_id: str,
        observations: List[Dict[str, Any]],
        *,
        model_alias: Optional[str] = None,
        endpoint_override: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Offline Shadow Policy Drafting from observed telemetry tuples."""
        _guard_off_pdp_hot_path("OFFLINE")

        creds = endpoint_override
        if creds is None and self.conn is not None and model_alias:
            creds = await resolve_vaulted_endpoint(self.conn, workspace_id, model_alias)

        if creds and creds.get("endpoint") and creds.get("api_key"):
            return await _call_openai_compatible_json(
                creds["endpoint"],
                creds["api_key"],
                (
                    "You are an offline FIDES security policy compiler. Output strict JSON with keys: "
                    "`allowed_destination_domains` (list[str]), `high_risk_tools` (list[str]), and `notes` (str)."
                ),
                {"workspace_id": workspace_id, "sample_observations": observations[:50]},
            )

        # Deterministic offline fallback when no BYOM endpoint is configured
        domains = sorted({str(o.get("destination_domain") or "").lower() for o in observations if o.get("destination_domain") and o.get("data_integrity") == "INTERNAL_VERIFIED"})
        high_risk = sorted({str(o.get("tool_name") or "") for o in observations if o.get("is_mutating_sink")})
        return {
            "mode": "deterministic_offline_fallback",
            "allowed_destination_domains": domains,
            "high_risk_tools": high_risk,
            "notes": "Synthesized offline without external LLM call.",
        }

    async def generate_eu_ai_act_narrative(
        self,
        workspace_id: str,
        incident: Dict[str, Any],
        *,
        model_alias: Optional[str] = None,
        endpoint_override: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Generates an offline EU AI Act Article 12/14 & OWASP ASI01-ASI10 incident narrative."""
        _guard_off_pdp_hot_path("OFFLINE")

        creds = endpoint_override
        if creds is None and self.conn is not None and model_alias:
            creds = await resolve_vaulted_endpoint(self.conn, workspace_id, model_alias)

        if creds and creds.get("endpoint") and creds.get("api_key"):
            return await _call_openai_compatible_json(
                creds["endpoint"],
                creds["api_key"],
                (
                    "Generate a concise EU AI Act Article 12/14 & OWASP ASI incident narrative as strict JSON "
                    "with keys: `summary`, `root_cause`, `owasp_asi`, `remediation`."
                ),
                {"workspace_id": workspace_id, "incident": incident},
            )

        return {
            "summary": f"Policy action {incident.get('action', 'DENY')} enforced on {incident.get('node_id', 'sink')}.",
            "root_cause": incident.get("violation_code") or "PROVENANCE_VIOLATION",
            "owasp_asi": incident.get("owasp_asi") or ["ASI01"],
            "remediation": "Review untrusted provenance lineage and confirm FIDES slot integrity.",
        }

    async def verify_tier2_escalation(
        self,
        *,
        workspace_id: str,
        user_turn_goal: str,
        tool_diff: Dict[str, Any],
        origin_excerpt: str,
        model_alias: Optional[str] = None,
        endpoint_override: Optional[Dict[str, str]] = None,
        tier: str = "TIER2_ESCALATION",
    ) -> Dict[str, Any]:
        """
        Opt-In Isolated Tier-2 Escalation Verifier:
        - Stateless, tool-less, zero conversation history.
        - Receives ONLY `{user_turn_goal, tool_diff, origin_excerpt}` (+-250 chars).
        """
        _guard_off_pdp_hot_path(tier)

        minimal_payload = {
            "user_turn_goal": str(user_turn_goal)[:500],
            "tool_diff": tool_diff,
            "origin_excerpt": str(origin_excerpt)[:500],
        }

        creds = endpoint_override
        if creds is None and self.conn is not None and model_alias:
            creds = await resolve_vaulted_endpoint(self.conn, workspace_id, model_alias)

        if not (creds and creds.get("endpoint") and creds.get("api_key")):
            return {
                "verdict": "REQUIRE_APPROVAL",
                "confidence": 0.0,
                "reason": "BYOM Tier-2 endpoint not configured; defaulting fail-closed to REQUIRE_APPROVAL.",
            }

        return await _call_openai_compatible_json(
            creds["endpoint"],
            creds["api_key"],
            (
                "You are an isolated stateless Tier-2 security verifier with NO tools and NO conversation history. "
                "Evaluate whether `tool_diff` is faithfully authorized by `user_turn_goal` given `origin_excerpt`. "
                "Return strict JSON: `{\"verdict\": \"ALLOW\" | \"REQUIRE_APPROVAL\" | \"DENY\", \"confidence\": float, \"reason\": str}`."
            ),
            minimal_payload,
        )
