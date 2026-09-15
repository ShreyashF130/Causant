# src/proxy/telemetry_shipper.py
import asyncio
import hashlib
import logging
import uuid
from typing import Any, Dict, List
import httpx

logger = logging.getLogger("causant.proxy.telemetry")

class ZeroKnowledgeTelemetryShipper:
    """
    Asynchronous Zero-Knowledge Outbox.
    Converts raw MCP payloads into cryptographic SHA-256 fingerprints
    and dispatches them to the Causant Cloud PostgreSQL control plane.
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
            timeout=5.0
        )
        self._worker_task = asyncio.create_task(self._flush_loop())
        logger.info("[Telemetry Shipper] Zero-Knowledge background pipeline initialized.")

    async def stop(self):
        if self._worker_task:
            self._worker_task.cancel()
        if self._client:
            await self._client.aclose()

    def record_node_event(
        self,
        session_id: str,
        node_type: str,
        tool_name: str,
        raw_payload: str,
        threat_score: float,
        is_tainted: bool,
        node_id: str | None = None
    ) -> str:
        assigned_id = node_id or str(uuid.uuid4())
        # Cryptographic Hash of the Payload (Zero-Knowledge)
        payload_hash = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
        
        telemetry_event = {
            "payload_type": "node",
            "node_id": assigned_id,
            "session_id": session_id,
            "node_type": node_type,
            "tool_name": tool_name,
            "payload_hash": payload_hash,
            "payload_length": len(raw_payload),
            "threat_score": threat_score,
            "is_tainted": is_tainted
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
        confidence_score: float
    ):
        edge_event = {
            "payload_type": "edge",
            "edge_id": str(uuid.uuid4()),
            "session_id": session_id,
            "source_node_id": source_node_id,
            "target_node_id": target_node_id,
            "flow_class": flow_class,
            "detection_tier": "TIER2_ONNX",
            "confidence_score": confidence_score
        }
        try:
            self.queue.put_nowait(edge_event)
        except asyncio.QueueFull:
            pass

    async def _flush_loop(self):
        while True:
            await asyncio.sleep(self.flush_interval_sec)
            batch: List[Dict[str, Any]] = []
            while not self.queue.empty() and len(batch) < 100:
                batch.append(self.queue.get_nowait())

            if not batch or not self._client:
                continue

            try:
                resp = await self._client.post(
                    f"{self.cloud_gateway_url}/api/v1/telemetry",
                    json=batch
                )
                if resp.status_code not in (200, 202):
                    logger.warning(f"[Telemetry Shipper] Ingestion rejected with status {resp.status_code}: {resp.text}")
            except Exception as ex:
                logger.debug(f"[Telemetry Shipper] Ingestion network failure: {ex}")