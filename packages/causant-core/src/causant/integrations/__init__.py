# packages/causant-core/src/causant/integrations/__init__.py
"""Causant Integrations Package."""

from causant.integrations.rag_shield import SecureVectorStore
from causant.integrations.enterprise import (
    inject_opentelemetry_attributes,
    emit_structured_json_log,
    build_slack_block_kit_payload,
    send_slack_alert_non_blocking,
    send_generic_webhook_non_blocking,
    dispatch_enterprise_integrations,
)

__all__ = [
    "SecureVectorStore",
    "inject_opentelemetry_attributes",
    "emit_structured_json_log",
    "build_slack_block_kit_payload",
    "send_slack_alert_non_blocking",
    "send_generic_webhook_non_blocking",
    "dispatch_enterprise_integrations",
]

