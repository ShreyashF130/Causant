# apps/causant-cloud/src/services/siem_dispatcher.py

import httpx
import logging
import asyncpg
from src.core.crypto import decrypt_vault_secret

logger = logging.getLogger("causant.siem")

class SiemEventDispatcher:
    def __init__(self, db_pool: asyncpg.Pool):
        self.pool = db_pool

    async def forward_threat_event(self, workspace_id: str, event_data: dict):
        try:
            async with self.pool.acquire() as conn:
                integration = await conn.fetchrow(
                    """
                    SELECT splunk_hec_url, encrypted_splunk_token, splunk_crypto_nonce
                    FROM workspace_integrations 
                    WHERE workspace_id = $1::uuid AND is_splunk_enabled = TRUE
                    """,
                    workspace_id
                )
                
                if not integration:
                    return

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

                async with httpx.AsyncClient(timeout=2.0) as client:
                    await client.post(integration["splunk_hec_url"], json=payload, headers=headers)
                    
        except asyncpg.exceptions.UndefinedTableError:
            # The table does not exist yet. Ignore silently.
            return
        except Exception as e:
            logger.error(f"SIEM Dispatch Failed: {e}")