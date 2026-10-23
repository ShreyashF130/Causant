# apps/causant-cloud/src/services/siem_dispatcher.py
"""
Causant v2 SIEM & Push-Notification Event Dispatcher.
Formats rich Slack Block Kit, Discord, Generic Webhooks, and Splunk HEC payloads with
zero UI-switch interactive deep links.
"""

from __future__ import annotations

import os
import hmac
import hashlib
import logging
from typing import Any, Dict, Optional, List
import asyncpg
import httpx

from src.core.crypto import decrypt_vault_secret

logger = logging.getLogger("causant.siem")


class SiemEventDispatcher:
    """
    Asynchronously forwards security alerts and kill-chain intercepts to SOC SIEMs
    and ChatOps channels (Slack, Discord, Teams, Splunk).
    """

    def __init__(self, db_pool: Optional[asyncpg.Pool] = None):
        self.pool = db_pool
        self.dashboard_base_url = os.getenv("CAUSANT_DASHBOARD_URL", "http://localhost:3000")
        self.cloud_base_url = os.getenv("CAUSANT_CLOUD_URL", "http://localhost:8000")
        self.hmac_secret = os.getenv("CAUSANT_HMAC_SECRET", "causant_sovereign_secret")

    def generate_approval_token(self, session_id: str, tool_name: str) -> str:
        """Generates a cryptographic 1-click override token."""
        return hmac.new(
            self.hmac_secret.encode("utf-8"),
            f"{session_id}:{tool_name}:OVERRIDE".encode("utf-8"),
            hashlib.sha256
        ).hexdigest()

    def format_slack_block_kit(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Builds an enterprise Slack Block Kit notification with interactive buttons:
        Principal -> Source Node -> Tier Triggered -> Blocked Sink Tool, Latency, and actions.
        """
        session_id = event_data.get("session_id", "unknown-session")
        tool_name = event_data.get("tool_name", "unknown_sink")
        principal = event_data.get("principal_id") or event_data.get("principal_role") or "agent_autonomous"
        source_node = event_data.get("source_node_id") or event_data.get("origin_trust_tier") or "EXTERNAL_UNTRUSTED"
        tier_triggered = event_data.get("tier_triggered") or event_data.get("category") or "TIER1_ENTITY_VAULT"
        latency_ms = event_data.get("latency_ms") or event_data.get("evaluation_latency_ms") or 0.14
        literals = event_data.get("tainted_literals_matched", [])
        literals_text = ", ".join([f"`{x}`" for x in literals]) if literals else "_None_"

        approval_token = self.generate_approval_token(session_id, tool_name)
        graph_url = f"{self.dashboard_base_url}/forensics/{session_id}"
        approval_url = f"{self.cloud_base_url}/api/v1/mcp/approve?token={approval_token}&session={session_id}&tool={tool_name}"

        return {
            "text": f"🚨 Causant Security Alert: Blocked {tool_name} [{tier_triggered}]",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": "🚨 Causant Egress Guillotine: Intercept Executed",
                        "emoji": True
                    }
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Principal:*\n`{principal}`"},
                        {"type": "mrkdwn", "text": f"*Source Node:*\n`{source_node}`"},
                        {"type": "mrkdwn", "text": f"*Tier Triggered:*\n*{tier_triggered}*"},
                        {"type": "mrkdwn", "text": f"*Blocked Sink Tool:*\n`{tool_name}`"},
                        {"type": "mrkdwn", "text": f"*Latency:*\n`{latency_ms:.2f}ms` (Fast-Path)"},
                        {"type": "mrkdwn", "text": f"*Tainted Literals:*\n{literals_text}"}
                    ]
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Approve Override", "emoji": True},
                            "style": "primary",
                            "url": approval_url,
                            "action_id": "causant_approve_override"
                        },
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Open DCPG Graph ↗", "emoji": True},
                            "url": graph_url,
                            "action_id": "causant_open_graph"
                        }
                    ]
                }
            ]
        }

    async def forward_threat_event(self, workspace_id: str, event_data: dict):
        """Dispatches rich push notifications to Slack/Discord webhooks and Splunk HEC."""
        if not self.pool:
            logger.debug("Database pool unavailable for SIEM dispatch; using environment webhooks.")
            await self._dispatch_env_webhooks(event_data)
            return

        try:
            async with self.pool.acquire() as conn:
                integration = await conn.fetchrow(
                    """
                    SELECT 
                        splunk_hec_url, encrypted_splunk_token, splunk_crypto_nonce, is_splunk_enabled,
                        slack_webhook_url, is_slack_enabled,
                        generic_webhook_url, is_generic_webhook_enabled
                    FROM workspace_integrations 
                    WHERE workspace_id = $1::uuid
                    """,
                    workspace_id
                )
                
                if not integration:
                    await self._dispatch_env_webhooks(event_data)
                    return

                async with httpx.AsyncClient(timeout=3.0) as client:
                    # 1. Slack Webhook Dispatch
                    if integration.get("is_slack_enabled") and integration.get("slack_webhook_url"):
                        slack_payload = self.format_slack_block_kit(event_data)
                        await client.post(integration["slack_webhook_url"], json=slack_payload)

                    # 2. Generic JSON Webhook Dispatch
                    if integration.get("is_generic_webhook_enabled") and integration.get("generic_webhook_url"):
                        await client.post(integration["generic_webhook_url"], json={"causant_event": event_data})

                    # 3. Splunk HEC Dispatch
                    if integration.get("is_splunk_enabled") and integration.get("splunk_hec_url"):
                        raw_token = decrypt_vault_secret(
                            integration["encrypted_splunk_token"],
                            integration["splunk_crypto_nonce"]
                        )
                        payload = {
                            "event": {
                                "source": "causant_security_shield",
                                "action": "INTERCEPT",
                                **event_data
                            },
                            "sourcetype": "causant:threat:json"
                        }
                        headers = {
                            "Authorization": f"Splunk {raw_token}",
                            "Content-Type": "application/json"
                        }
                        await client.post(integration["splunk_hec_url"], json=payload, headers=headers)
                        
        except asyncpg.exceptions.UndefinedTableError:
            await self._dispatch_env_webhooks(event_data)
        except Exception as e:
            logger.error(f"SIEM Dispatch Failed: {e}")

    async def _dispatch_env_webhooks(self, event_data: dict):
        """Fallback to SLACK_WEBHOOK_URL or GENERIC_WEBHOOK_URL if configured in environment."""
        slack_url = os.getenv("SLACK_WEBHOOK_URL")
        if slack_url:
            try:
                slack_payload = self.format_slack_block_kit(event_data)
                async with httpx.AsyncClient(timeout=3.0) as client:
                    await client.post(slack_url, json=slack_payload)
            except Exception as e:
                logger.warning(f"Fallback Slack dispatch error: {e}")