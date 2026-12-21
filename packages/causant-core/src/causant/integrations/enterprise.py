# packages/causant-core/src/causant/integrations/enterprise.py
"""
Enterprise In-Infrastructure Integrations for Causant v2:
- OpenTelemetry (OTLP) Span Attribute Injection
- Structured JSON Logging (Datadog, AWS ECS, GCP Cloud Logging format)
- Real-Time Slack Block Kit Security Alerts (non-blocking daemon dispatch)
- HMAC-SHA256 Signed Enterprise Webhooks (non-blocking daemon dispatch)
"""

import os
import sys
import json
import time
import hmac
import hashlib
import logging
import threading
import urllib.request
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List

logger = logging.getLogger("causant.integrations")

# Optional OpenTelemetry import
try:
    from opentelemetry import trace as otel_trace
    from opentelemetry.trace import StatusCode as OTelStatusCode
    _HAS_OTEL = True
except ImportError:
    otel_trace = None
    OTelStatusCode = None
    _HAS_OTEL = False


def inject_opentelemetry_attributes(
    trace_id: str,
    verdict: str,
    violation_code: Optional[str] = None,
    taint_status: Optional[str] = None,
    why_stopped: Optional[str] = None,
    saga_rolled_back: bool = False,
    latency_ms: float = 0.0,
    threat_graph_url: Optional[str] = None,
    node_name: Optional[str] = None,
    *,
    operation_name: str = "invoke_agent",
    agent_name: Optional[str] = None,
    invocation_root: Optional[str] = None,
    data_source_id: Optional[str] = None,
    input_tokens: Optional[int] = None,
    output_tokens: Optional[int] = None,
    policy_action: Optional[str] = None,
    owasp_asi: Optional[List[str]] = None,
    root_cause_node: Optional[str] = None,
) -> bool:
    """
    Injects Causant security attributes + Dec-2026 OpenTelemetry GenAI semantic
    convention attributes into the active OpenTelemetry span.
    Safe to call in any environment; gracefully no-ops if OTel is not configured or not active.
    """
    if not _HAS_OTEL or otel_trace is None:
        return False

    try:
        current_span = otel_trace.get_current_span()
        if not current_span or not current_span.is_recording():
            return False

        # Causant security & provenance attributes
        current_span.set_attribute("causant.session_id", trace_id)
        current_span.set_attribute("causant.verdict", verdict)
        current_span.set_attribute("causant.policy.action", policy_action or verdict)
        current_span.set_attribute("causant.violation_code", violation_code or "")
        current_span.set_attribute("causant.taint_status", taint_status or verdict)
        current_span.set_attribute("causant.why_stopped", why_stopped or "")
        current_span.set_attribute("causant.saga_rolled_back", saga_rolled_back)
        current_span.set_attribute("causant.latency_ms", round(latency_ms, 2))
        if owasp_asi:
            current_span.set_attribute("causant.owasp.asi", ",".join(owasp_asi))
        if root_cause_node:
            current_span.set_attribute("causant.provenance.root_cause_node", root_cause_node)
        if threat_graph_url:
            current_span.set_attribute("causant.threat_graph_url", threat_graph_url)
        if node_name:
            current_span.set_attribute("causant.enforcing_node", node_name)

        # Dec-2026 OpenTelemetry GenAI Semantic Conventions
        current_span.set_attribute("gen_ai.operation.name", operation_name)
        current_span.set_attribute("gen_ai.conversation.id", trace_id)
        if agent_name or node_name:
            current_span.set_attribute("gen_ai.agent.name", agent_name or node_name or "")
        if invocation_root:
            current_span.set_attribute("gen_ai.agent.invocation.root", invocation_root)
        if data_source_id:
            current_span.set_attribute("gen_ai.data_source.id", data_source_id)
        if input_tokens is not None:
            current_span.set_attribute("gen_ai.usage.input_tokens", int(input_tokens))
        if output_tokens is not None:
            current_span.set_attribute("gen_ai.usage.output_tokens", int(output_tokens))

        if verdict in ("BLOCKED", "DENY") and OTelStatusCode is not None:
            current_span.set_status(OTelStatusCode.ERROR, description=f"Causant Policy Block: {violation_code}")

        return True
    except Exception as exc:
        logger.debug(f"Failed to inject OTel attributes: {exc}")
        return False


def emit_structured_json_log(
    trace_id: str,
    verdict: str,
    violation_code: Optional[str] = None,
    taint_status: Optional[str] = None,
    why_stopped: Optional[str] = None,
    saga_rolled_back: bool = False,
    latency_ms: float = 0.0,
    threat_graph_url: Optional[str] = None,
    node_name: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Emits a single-line Datadog / AWS ECS / Cloud Logging compatible JSON event.
    """
    level = "ERROR" if verdict == "BLOCKED" else ("WARN" if verdict == "HITL_PENDING" else "INFO")
    ts = datetime.now(timezone.utc).isoformat()

    event = {
        "timestamp": ts,
        "level": level,
        "logger": "causant.security",
        "service": os.getenv("CAUSANT_SERVICE_NAME", "causant-agent"),
        "session_id": trace_id,
        "verdict": verdict,
        "violation_code": violation_code or "",
        "taint_status": taint_status or verdict,
        "why_stopped": why_stopped or "",
        "saga_rolled_back": saga_rolled_back,
        "latency_ms": round(latency_ms, 2),
        "threat_graph_url": threat_graph_url or "",
        "enforcing_node": node_name or "",
        "message": f"Causant NeuroTaint Security Policy: {verdict}" + (f" [{violation_code}]" if violation_code else ""),
    }
    if extra:
        event["metadata"] = extra

    # Print to stderr for Datadog / container agent collection
    log_line = json.dumps(event)
    sys.stderr.write(log_line + "\n")
    sys.stderr.flush()
    return event


def build_slack_block_kit_payload(
    trace_id: str,
    verdict: str,
    violation_code: Optional[str] = None,
    why_stopped: Optional[str] = None,
    threat_graph_url: Optional[str] = None,
    org_slug: str = "default-org",
    workspace_slug: str = "prod",
    node_name: Optional[str] = None,
    bad_param: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Constructs a rich Slack Block Kit notification payload with interactive action buttons.
    """
    is_blocked = (verdict == "BLOCKED")
    icon = "🛑" if is_blocked else "⚠️"
    status_title = "SECURITY POLICY ENFORCED: EXECUTION BLOCKED" if is_blocked else "HITL STEP-UP APPROVAL REQUIRED"
    graph_url = threat_graph_url or f"http://localhost:3000/{org_slug}/{workspace_slug}/threat-graph?session_id={trace_id}"

    blocks: List[Dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{icon} Causant: {status_title}",
                "emoji": True
            }
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Workspace:*\n`{org_slug}/{workspace_slug}`"},
                {"type": "mrkdwn", "text": f"*Session ID:*\n`{trace_id[:16]}...`"},
                {"type": "mrkdwn", "text": f"*Verdict:*\n*{verdict}*"},
                {"type": "mrkdwn", "text": f"*Violation Code:*\n`{violation_code or 'UNKNOWN'}`"},
            ]
        }
    ]

    if bad_param or node_name or why_stopped:
        desc_parts = []
        if node_name:
            desc_parts.append(f"*Enforcing Sink:* `{node_name}`")
        if bad_param:
            desc_parts.append(f"*Offending Parameter:* `{bad_param}`")
        if why_stopped:
            desc_parts.append(f"*Reason:* {why_stopped}")

        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "\n".join(desc_parts)
            }
        })

    # Action buttons
    approve_url = f"{graph_url}&hitl_action=approve" if "?" in graph_url else f"{graph_url}?hitl_action=approve"
    reject_url = f"{graph_url}&hitl_action=reject" if "?" in graph_url else f"{graph_url}?hitl_action=reject"

    action_elements: List[Dict[str, Any]] = [
        {
            "type": "button",
            "text": {
                "type": "plain_text",
                "text": "🔎 Inspect Threat-Graph DAG",
                "emoji": True
            },
            "url": graph_url,
            "style": "primary"
        },
        {
            "type": "button",
            "text": {
                "type": "plain_text",
                "text": "✅ Approve & Resume",
                "emoji": True
            },
            "url": approve_url,
        },
        {
            "type": "button",
            "text": {
                "type": "plain_text",
                "text": "🛑 Reject & Rollback Saga",
                "emoji": True
            },
            "url": reject_url,
            "style": "danger"
        }
    ]

    blocks.append({
        "type": "actions",
        "elements": action_elements
    })

    return {"blocks": blocks}


def _dispatch_http_post(url: str, headers: Dict[str, str], body_bytes: bytes, timeout: float = 3.0) -> None:
    """Internal helper to dispatch an HTTP POST request synchronously on a background thread."""
    try:
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
    except Exception as exc:
        logger.debug(f"Background webhook dispatch to {url} failed: {exc}")


def send_slack_alert_non_blocking(
    webhook_url: str,
    payload: Dict[str, Any],
) -> None:
    """Dispatches a Slack Block Kit alert asynchronously in a background daemon thread."""
    if not webhook_url:
        return
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    t = threading.Thread(
        target=_dispatch_http_post,
        args=(webhook_url, headers, data, 2.5),
        daemon=True,
        name="causant-slack-alert"
    )
    t.start()


def send_generic_webhook_non_blocking(
    webhook_url: str,
    event_type: str,
    payload: Dict[str, Any],
    webhook_secret: Optional[str] = None,
) -> None:
    """
    Dispatches an HMAC-SHA256 signed JSON payload to an enterprise webhook receiver
    asynchronously in a background daemon thread.
    """
    if not webhook_url:
        return

    data = json.dumps(payload).encode("utf-8")
    ts = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        "X-Causant-Event": event_type,
        "X-Causant-Timestamp": ts,
    }

    if webhook_secret:
        msg = f"{ts}.{data.decode('utf-8', errors='ignore')}".encode("utf-8")
        sig = hmac.new(webhook_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        headers["X-Causant-Signature-256"] = f"v1={sig}"

    t = threading.Thread(
        target=_dispatch_http_post,
        args=(webhook_url, headers, data, 3.0),
        daemon=True,
        name="causant-hmac-webhook"
    )
    t.start()


def dispatch_enterprise_integrations(
    trace_id: str,
    verdict: str,
    violation_code: Optional[str] = None,
    why_stopped: Optional[str] = None,
    taint_status: Optional[str] = None,
    saga_rolled_back: bool = False,
    latency_ms: float = 0.0,
    node_name: Optional[str] = None,
    bad_param: Optional[str] = None,
    org_slug: str = "default-org",
    workspace_slug: str = "prod",
    slack_webhook_url: Optional[str] = None,
    webhook_url: Optional[str] = None,
    webhook_secret: Optional[str] = None,
    json_logs: bool = False,
    otel_enabled: bool = True,
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    """
    Central dispatcher coordinating OpenTelemetry, Structured Logs, Slack Alerts, and Webhooks.
    """
    threat_graph_url = f"http://localhost:3000/{org_slug}/{workspace_slug}/threat-graph?session_id={trace_id}"

    # 1. OpenTelemetry
    if otel_enabled:
        inject_opentelemetry_attributes(
            trace_id=trace_id,
            verdict=verdict,
            violation_code=violation_code,
            taint_status=taint_status,
            why_stopped=why_stopped,
            saga_rolled_back=saga_rolled_back,
            latency_ms=latency_ms,
            threat_graph_url=threat_graph_url,
            node_name=node_name,
        )

    # 2. Structured JSON Logs
    if json_logs or os.getenv("CAUSANT_LOG_FORMAT", "").lower() == "json":
        emit_structured_json_log(
            trace_id=trace_id,
            verdict=verdict,
            violation_code=violation_code,
            taint_status=taint_status,
            why_stopped=why_stopped,
            saga_rolled_back=saga_rolled_back,
            latency_ms=latency_ms,
            threat_graph_url=threat_graph_url,
            node_name=node_name,
            extra=extra,
        )

    # 3. Slack Block Kit Alert (for BLOCKED or HITL_PENDING)
    effective_slack_url = slack_webhook_url or os.getenv("CAUSANT_SLACK_WEBHOOK_URL")
    if effective_slack_url and verdict in ("BLOCKED", "HITL_PENDING"):
        slack_payload = build_slack_block_kit_payload(
            trace_id=trace_id,
            verdict=verdict,
            violation_code=violation_code,
            why_stopped=why_stopped,
            threat_graph_url=threat_graph_url,
            org_slug=org_slug,
            workspace_slug=workspace_slug,
            node_name=node_name,
            bad_param=bad_param,
        )
        send_slack_alert_non_blocking(effective_slack_url, slack_payload)

    # 4. Enterprise Webhook Dispatch (for BLOCKED or HITL_PENDING)
    effective_webhook_url = webhook_url or os.getenv("CAUSANT_WEBHOOK_URL")
    effective_secret = webhook_secret or os.getenv("CAUSANT_WEBHOOK_SECRET")
    if effective_webhook_url and verdict in ("BLOCKED", "HITL_PENDING"):
        webhook_payload = {
            "event": f"security.{verdict.lower()}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": trace_id,
            "verdict": verdict,
            "violation_code": violation_code,
            "taint_status": taint_status or verdict,
            "why_stopped": why_stopped,
            "saga_rolled_back": saga_rolled_back,
            "latency_ms": round(latency_ms, 2),
            "threat_graph_url": threat_graph_url,
            "enforcing_node": node_name,
            "bad_parameter": bad_param,
            "org_slug": org_slug,
            "workspace_slug": workspace_slug,
        }
        send_generic_webhook_non_blocking(
            effective_webhook_url,
            event_type=f"security.{verdict.lower()}",
            payload=webhook_payload,
            webhook_secret=effective_secret,
        )

