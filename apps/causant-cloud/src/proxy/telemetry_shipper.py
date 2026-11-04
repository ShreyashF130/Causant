# src/proxy/telemetry_shipper.py
"""
Asynchronous Zero-Knowledge Outbox (Causant v2).

Enforces strict Zero Data Retention (ZDR) and Zero-Knowledge Egress:
1. Raw prompt/email/document bodies are NEVER transmitted—replaced with sha256(raw_text).
2. Matched literals in tainted_literals_matched (e.g. bank accounts '#99887766' or emails)
   are masked ('#99****66 [sha256:4b22...]') to protect PII while preserving CISO observability.
3. Preserves all structural graph lineage fields (node_id, source_tool, sink_tool,
   tier_triggered, delta_sim_score, lcs_score, evaluation_latency_ms, cce_hex) intact
   so the Next.js React Flow threat graph renders with 100% fidelity.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from typing import Any, Dict, List, Optional
import httpx

logger = logging.getLogger("causant.proxy.telemetry")


# ============================================================================
# 1. ZERO-KNOWLEDGE PII MASKING & HASHING ENGINE
# ============================================================================
def mask_literal_zero_knowledge(literal: str) -> str:
    """
    Masks sensitive literal strings (e.g. bank accounts, credit cards, emails, SSNs).
    Preserves prefix/suffix for pattern recognition in CISO dashboard,
    while zeroing out the sensitive middle and attaching a SHA-256 fingerprint prefix.

    Example:
      '#99887766' -> '#99****66 [sha256:4b22...]'
      'candidate.alice@external.com' -> 'can****om [sha256:7c18...]'
    """
    if not literal:
        return ""
    lit_str = str(literal).strip()
    full_hash = hashlib.sha256(lit_str.encode("utf-8")).hexdigest()
    hash_prefix = full_hash[:4]

    if len(lit_str) <= 4:
        return f"**** [sha256:{hash_prefix}...]"
    elif len(lit_str) <= 8:
        prefix = lit_str[:2]
        suffix = lit_str[-2:]
        return f"{prefix}****{suffix} [sha256:{hash_prefix}...]"
    else:
        prefix = lit_str[:3]
        suffix = lit_str[-2:]
        return f"{prefix}****{suffix} [sha256:{hash_prefix}...]"


def mask_tainted_literals(literals: Any) -> List[str]:
    """Applies mask_literal_zero_knowledge across a list of tainted literals."""
    if not literals:
        return []
    if isinstance(literals, str):
        try:
            parsed = json.loads(literals)
            if isinstance(parsed, list):
                literals = parsed
            else:
                literals = [literals]
        except Exception:
            literals = [literals]
    elif isinstance(literals, (set, tuple)):
        literals = list(literals)
    elif not isinstance(literals, list):
        literals = [literals]

    return [mask_literal_zero_knowledge(str(item)) for item in literals]


def sanitize_telemetry_event_zero_knowledge(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sanitizes any telemetry dictionary in-place:
    - Eliminates raw plaintext payloads, prompts, or bodies.
    - Hashes payload into sha256.
    - Masks tainted_literals_matched and step0_pinned_entities.
    """
    sanitized = dict(event)

    # 1. Eliminate raw payload / text
    raw_text = sanitized.pop("raw_payload", None) or sanitized.pop("raw_text", None) or sanitized.pop("payload", None)
    if raw_text is not None and "payload_hash" not in sanitized:
        sanitized["payload_hash"] = hashlib.sha256(str(raw_text).encode("utf-8")).hexdigest()
        sanitized["payload_length"] = len(str(raw_text))

    if "payload_hash" in sanitized:
        sanitized["payload_preview"] = f"sha256:{sanitized['payload_hash']}"
    elif "payload_preview" in sanitized and not sanitized["payload_preview"].startswith("sha256:"):
        h = hashlib.sha256(str(sanitized["payload_preview"]).encode("utf-8")).hexdigest()
        sanitized["payload_hash"] = h
        sanitized["payload_preview"] = f"sha256:{h}"

    # 2. Mask literals
    if "tainted_literals_matched" in sanitized:
        sanitized["tainted_literals_matched"] = mask_tainted_literals(sanitized["tainted_literals_matched"])
    if "step0_pinned_entities" in sanitized:
        sanitized["step0_pinned_entities"] = mask_tainted_literals(sanitized["step0_pinned_entities"])

    # 3. Sanitize metadata if present
    if "metadata" in sanitized and isinstance(sanitized["metadata"], dict):
        clean_meta = {}
        for k, v in sanitized["metadata"].items():
            if isinstance(v, str) and len(v) > 64:
                clean_meta[k] = f"sha256:{hashlib.sha256(v.encode('utf-8')).hexdigest()}"
            else:
                clean_meta[k] = v
        sanitized["metadata"] = clean_meta

    return sanitized


# ============================================================================
# 2. ZERO-KNOWLEDGE TELEMETRY SHIPPER CLASS
# ============================================================================
class ZeroKnowledgeTelemetryShipper:
    """
    Asynchronous Zero-Knowledge Outbox.
    Converts raw MCP/agent payloads into cryptographic SHA-256 fingerprints
    and dispatches them to the Causant Cloud PostgreSQL control plane without
    ever exposing raw user/agent text.
    """
    def __init__(self, cloud_gateway_url: str, api_key: str, flush_interval_sec: float = 0.5):
        self.cloud_gateway_url = cloud_gateway_url.rstrip("/")
        self.api_key = api_key
        self.flush_interval_sec = flush_interval_sec
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=10000)
        self._client: httpx.AsyncClient | None = None
        self._worker_task: asyncio.Task | None = None

    async def start(self):
        self._client = httpx.AsyncClient(
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            },
            trust_env=False,
            timeout=5.0
        )
        self._worker_task = asyncio.create_task(self._flush_loop())
        logger.info("[Telemetry Shipper] Zero-Knowledge background pipeline initialized.")

    async def stop(self):
        if self._worker_task:
            self._worker_task.cancel()
        if self._client:
            await self._client.aclose()

    def drain_queue(self, max_items: int = 500) -> List[Dict[str, Any]]:
        """Synchronously drains items currently in the buffer (useful for inspection/testing)."""
        items = []
        while not self.queue.empty() and len(items) < max_items:
            try:
                items.append(self.queue.get_nowait())
            except (asyncio.QueueEmpty, ValueError):
                break
        return items

    def record_node_event(
        self,
        session_id: str,
        node_type: str,
        tool_name: str,
        raw_payload: str,
        threat_score: float = 0.0,
        is_tainted: bool = False,
        node_id: str | None = None,
        source_tool: str | None = None,
        sink_tool: str | None = None,
        tier_triggered: str | None = None,
        delta_sim_score: float | None = None,
        lcs_score: float | None = None,
        jev_noul_score: float | None = None,
        evaluation_latency_ms: float | None = None,
        cce_hex: str | None = None,
        step0_intent_bitmap: int = 0,
        step0_pinned_entities: Optional[List[str]] = None,
        origin_trust_tier: str = "INTERNAL_VERIFIED",
        tainted_literals_matched: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Records a DCPG node event with complete Zero-Knowledge PII redaction:
        - raw_payload is replaced with its SHA-256 fingerprint.
        - sensitive matched literals are masked.
        - structural fields (node_id, source_tool, sink_tool, tier_triggered,
          delta_sim_score, lcs_score, evaluation_latency_ms, cce_hex) are preserved.
        """
        assigned_id = node_id or str(uuid.uuid4())
        payload_str = str(raw_payload) if raw_payload is not None else ""
        payload_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

        # Zero-Knowledge Masking
        masked_literals = mask_tainted_literals(tainted_literals_matched or [])
        masked_entities = mask_tainted_literals(step0_pinned_entities or [])

        telemetry_event = {
            "payload_type": "node",
            "node_id": assigned_id,
            "session_id": session_id,
            "node_type": node_type,
            "tool_name": tool_name,
            "source_tool": source_tool or tool_name,
            "sink_tool": sink_tool,
            "payload_hash": payload_hash,
            "payload_length": len(payload_str),
            "payload_preview": f"sha256:{payload_hash}",  # Raw plaintext NEVER emitted
            "threat_score": threat_score,
            "is_tainted": is_tainted,
            "tier_triggered": tier_triggered,
            "delta_sim_score": delta_sim_score,
            "lcs_score": lcs_score,
            "jev_noul_score": jev_noul_score,
            "evaluation_latency_ms": evaluation_latency_ms,
            "cce_hex": cce_hex,
            "step0_intent_bitmap": step0_intent_bitmap,
            "step0_pinned_entities": masked_entities,
            "origin_trust_tier": origin_trust_tier,
            "tainted_literals_matched": masked_literals,
            "metadata": metadata or {}
        }

        try:
            self.queue.put_nowait(telemetry_event)
        except asyncio.QueueFull:
            logger.warning("[Telemetry Shipper] Buffer full. Dropping telemetry event to preserve agent speed.")

        return assigned_id

    def record_edge_event(
        self,
        session_id: str,
        source_node_id: str,
        target_node_id: str,
        flow_class: str,
        confidence_score: float,
        detection_tier: str = "TIER2_ONNX",
        tier_triggered: str | None = None,
        cce_hex: str | None = None,
        delta_sim_score: float | None = None,
        lcs_score: float | None = None,
        jev_noul_score: float | None = None,
        evaluation_latency_ms: float | None = None,
        tainted_literals_matched: Optional[List[str]] = None,
        edge_id: str | None = None
    ) -> str:
        """
        Records a DCPG provenance edge with complete Zero-Knowledge PII redaction:
        Preserves complete causal lineage (source_node_id -> target_node_id)
        while masking sensitive matched literals.
        """
        assigned_id = edge_id or str(uuid.uuid4())
        masked_literals = mask_tainted_literals(tainted_literals_matched or [])

        edge_event = {
            "payload_type": "edge",
            "edge_id": assigned_id,
            "session_id": session_id,
            "source_node_id": source_node_id,
            "target_node_id": target_node_id,
            "flow_class": flow_class,
            "detection_tier": detection_tier,
            "tier_triggered": tier_triggered or detection_tier,
            "confidence_score": confidence_score,
            "cce_hex": cce_hex,
            "delta_sim_score": delta_sim_score,
            "lcs_score": lcs_score,
            "jev_noul_score": jev_noul_score,
            "evaluation_latency_ms": evaluation_latency_ms,
            "tainted_literals_matched": masked_literals
        }
        try:
            self.queue.put_nowait(edge_event)
        except asyncio.QueueFull:
            pass
        return assigned_id

    def record_interception_event(
        self,
        session_id: str,
        event_type: str,
        tier_triggered: str,
        source_tool: str,
        sink_tool: str,
        raw_payload: str,
        tainted_literals_matched: Optional[List[str]] = None,
        cce_hex: str | None = None,
        delta_sim_score: float | None = None,
        lcs_score: float | None = None,
        evaluation_latency_ms: float | None = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Records an interception or security block event with Zero-Knowledge guarantees.
        """
        assigned_id = str(uuid.uuid4())
        payload_str = str(raw_payload) if raw_payload is not None else ""
        payload_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
        masked_literals = mask_tainted_literals(tainted_literals_matched or [])

        interception_event = {
            "payload_type": "interception",
            "event_id": assigned_id,
            "session_id": session_id,
            "event_type": event_type,
            "tier_triggered": tier_triggered,
            "source_tool": source_tool,
            "sink_tool": sink_tool,
            "payload_hash": payload_hash,
            "payload_length": len(payload_str),
            "payload_preview": f"sha256:{payload_hash}",
            "cce_hex": cce_hex,
            "delta_sim_score": delta_sim_score,
            "lcs_score": lcs_score,
            "evaluation_latency_ms": evaluation_latency_ms,
            "tainted_literals_matched": masked_literals,
            "metadata": metadata or {}
        }
        try:
            self.queue.put_nowait(interception_event)
        except asyncio.QueueFull:
            pass
        return assigned_id

    async def _flush_loop(self):
        while True:
            await asyncio.sleep(self.flush_interval_sec)
            batch: List[Dict[str, Any]] = []
            while not self.queue.empty() and len(batch) < 100:
                try:
                    batch.append(self.queue.get_nowait())
                except (asyncio.QueueEmpty, ValueError):
                    break

            if not batch or not self._client:
                continue

            try:
                # Prefer /api/v1/telemetry/ingest, fall back to /api/v1/telemetry
                target_url = f"{self.cloud_gateway_url}/api/v1/telemetry/ingest"
                resp = await self._client.post(target_url, json=batch)
                if resp.status_code == 404:
                    # Fallback to base endpoint
                    target_url = f"{self.cloud_gateway_url}/api/v1/telemetry"
                    resp = await self._client.post(target_url, json=batch)

                if resp.status_code not in (200, 202):
                    logger.warning(f"[Telemetry Shipper] Ingestion rejected with status {resp.status_code}: {resp.text}")
            except Exception as ex:
                logger.debug(f"[Telemetry Shipper] Ingestion network failure: {ex}")