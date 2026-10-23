# packages/causant-core/src/causant/security/receipt.py
"""
Causant v2 In-Band Agent Chat Receipt & OpenTelemetry (OTel) Span Injection.

Provides:
1. `generate_causant_receipt`: Creates structured JSON-RPC `_meta.causant_receipt` containing
   a Markdown summary card, tier_triggered, tainted_literals_matched, 1-click HMAC approval link,
   and deep-link URL to `http://localhost:3000/forensics/{session_id}`.
2. `inject_otel_attributes`: Attaches `causant.tainted`, `causant.tier_triggered`, `causant.delta_sim`,
   and `causant.latency_ms` to active OpenTelemetry spans for Datadog / LangSmith / Grafana visibility.
"""

from __future__ import annotations

import os
import hmac
import hashlib
from typing import Any, Dict, List, Optional


def generate_causant_receipt(
    session_id: str,
    tool_name: str,
    action: str,  # "BLOCKED" or "HITL_HOLD"
    tier_triggered: str,
    tainted_literals_matched: Optional[List[str]] = None,
    latency_ms: float = 0.14,
    delta_sim_score: Optional[float] = None,
    secret_key: Optional[str] = None,
    saga_rollback: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """
    Constructs the in-band agent chat receipt.
    Returned in JSON-RPC responses under `_meta.causant_receipt` so agents/users see
    instant push security feedback without needing to keep the dashboard open.
    """
    secret = secret_key or os.getenv("CAUSANT_HMAC_SECRET", "causant_sovereign_secret")
    matched = tainted_literals_matched or []

    # 1-Click Cryptographic HMAC approval token
    approval_token = hmac.new(
        secret.encode("utf-8"),
        f"{session_id}:{tool_name}:{action}".encode("utf-8"),
        hashlib.sha256
    ).hexdigest()

    dashboard_url = os.getenv("CAUSANT_DASHBOARD_URL", "http://localhost:3000")
    cloud_url = os.getenv("CAUSANT_CLOUD_URL", "http://localhost:8000")
    deep_link = f"{dashboard_url}/forensics/{session_id}"
    approval_link = f"{cloud_url}/api/v1/mcp/approve?token={approval_token}&session={session_id}&tool={tool_name}"

    status_badge = "🚨 BLOCKED" if action == "BLOCKED" else "⏸️ HITL APPROVAL REQUIRED"
    literals_formatted = ", ".join([f"`{lit}`" for lit in matched]) if matched else "_None_"

    rollback_summary = ""
    if saga_rollback:
        rollback_summary = (
            f"- **Saga Rollback:** `{len(saga_rollback)}` compensating actions executed/planned in reverse order:\n"
            + "".join([f"  - `{item.get('original_tool')}` ➔ `{item.get('compensating_tool')}` [{item.get('status', 'ROLLED_BACK')}]\n" for item in saga_rollback])
        )

    markdown_card = (
        f"### {status_badge}: `{tool_name}`\n"
        f"- **Defence Tier:** `{tier_triggered}`\n"
        f"- **Evaluation Latency:** `{latency_ms:.2f}ms`\n"
        f"- **Tainted Literals Matched:** {literals_formatted}\n"
        + (f"- **ΔSim Contrastive Score:** `{delta_sim_score:.4f}`\n" if delta_sim_score is not None else "")
        + rollback_summary
        + f"\n"
        f"👉 [**Inspect Attack Graph in Dashboard**]({deep_link})  \n"
        f"⚡ [**1-Click Cryptographic Approval**]({approval_link})\n"
    )

    return {
        "status": action,
        "summary_markdown": markdown_card,
        "tier_triggered": tier_triggered,
        "tainted_literals_matched": matched,
        "delta_sim_score": delta_sim_score,
        "latency_ms": latency_ms,
        "approval_link": approval_link,
        "approval_token": approval_token,
        "deep_link_url": deep_link,
        "session_id": session_id,
        "saga_rollback": saga_rollback or []
    }


def inject_otel_attributes(
    tainted: bool,
    tier_triggered: Optional[str] = None,
    delta_sim: Optional[float] = None,
    latency_ms: Optional[float] = None
) -> None:
    """
    Safely enriches active OpenTelemetry spans with Causant security telemetry.
    No-ops gracefully if OpenTelemetry is not installed or no active span exists.
    """
    try:
        from opentelemetry import trace
        span = trace.get_current_span()
        if span and span.is_recording():
            span.set_attribute("causant.tainted", bool(tainted))
            if tier_triggered:
                span.set_attribute("causant.tier_triggered", str(tier_triggered))
            if delta_sim is not None:
                span.set_attribute("causant.delta_sim", float(delta_sim))
            if latency_ms is not None:
                span.set_attribute("causant.latency_ms", float(latency_ms))
    except Exception:
        # Graceful no-op when OTel is not active in the caller process
        pass
