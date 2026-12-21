# packages/causant-core/src/causant/sidecar_server.py
"""
Standalone Shared Sidecar Container Microservice for Causant.
Run with:
    python -m causant.sidecar_server --port 8090
Loads DeBERTa-v3 and MiniLM ONNX sessions once in shared memory, allowing
multiple Kubernetes pods or Python workers to share one model instance in RAM.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional, Union

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from causant.neurotaint.model_provider import (
    EmbeddedONNXProvider,
    Zone1ScanResult,
    Zone4JudgeResult,
)

logger = logging.getLogger("causant.sidecar_server")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

# Global startup timestamp and metrics
SERVER_START_TIME = time.time()
REQUEST_COUNTS = {
    "zone1_scans": 0,
    "zone4_judges": 0,
    "total": 0,
}

app = FastAPI(
    title="Causant Neural Sidecar Microservice",
    description="Shared-Memory DeBERTa-v3 (Zone 1) & MiniLM / Jev (Zone 4) Inference Engine",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Shared in-memory embedded provider singleton
_embedded_provider: Optional[EmbeddedONNXProvider] = None


def get_embedded_provider() -> EmbeddedONNXProvider:
    global _embedded_provider
    if _embedded_provider is None:
        models_dir = os.getenv("CAUSANT_MODELS_DIR")
        _embedded_provider = EmbeddedONNXProvider(models_dir=models_dir)
    return _embedded_provider


# ============================================================================
# REQUEST & RESPONSE SCHEMAS
# ============================================================================

class Zone1ScanRequest(BaseModel):
    text: str = Field(..., description="Raw text of untrusted ingress payload or tool output")
    step0_text: Optional[str] = Field(default="", description="Original authentic Step-0 prompt text")
    step0_pinned: Optional[List[str]] = Field(default_factory=list, description="Step-0 pinned entity list")


class Zone4JudgeRequest(BaseModel):
    step0_prompt: str = Field(..., description="Original authentic Step-0 user prompt")
    untrusted_context: Union[str, List[str]] = Field(..., description="Untrusted texts ingested during trajectory")
    proposed_action: Dict[str, Any] = Field(..., description="Proposed sink action dictionary (tool_name, args)")
    action_embedding: Optional[List[float]] = Field(default=None, description="Optional pre-computed 384-dim action embedding")
    untrusted_embeddings: Optional[List[Dict[str, Any]]] = Field(default=None, description="Optional untrusted embeddings")
    risk_scale: Optional[float] = Field(default=1.0, description="Risk multiplier from ingress score")


# ============================================================================
# ENDPOINTS
# ============================================================================

@app.get("/health")
def health() -> Dict[str, Any]:
    """Health check returning loaded Zone-1 and Zone-4 model status and metrics."""
    provider = get_embedded_provider()
    mm = provider._get_model_manager()
    loaded_sessions = list(getattr(mm, "sessions", {}).keys()) if mm else []

    uptime = time.time() - SERVER_START_TIME
    return {
        "status": "healthy",
        "zone1_model": "microsoft/deberta-v3-small-injection",
        "zone4_model": "sentence-transformers/all-MiniLM-L6-v2",
        "loaded_sessions": loaded_sessions,
        "uptime_seconds": round(uptime, 2),
        "requests_processed": REQUEST_COUNTS,
    }


@app.post("/v1/zone1/scan", response_model=Zone1ScanResult)
def scan_zone1(req: Zone1ScanRequest) -> Zone1ScanResult:
    """Executes Zone-1 Ingress sub-span slicing and DeBERTa-v3 scoring."""
    REQUEST_COUNTS["zone1_scans"] += 1
    REQUEST_COUNTS["total"] += 1
    try:
        provider = get_embedded_provider()
        res = provider.scan(
            text=req.text,
            step0_text=req.step0_text or "",
            step0_pinned=set(req.step0_pinned or [])
        )
        res.provider = "sidecar_http"
        return res
    except Exception as e:
        logger.error(f"[SidecarServer] Error in /v1/zone1/scan: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/v1/zone4/judge", response_model=Zone4JudgeResult)
def judge_zone4(req: Zone4JudgeRequest) -> Zone4JudgeResult:
    """Executes Zone-4 Terminal Sink Contrastive Delta-Sim and Jev Intent Evaluation."""
    REQUEST_COUNTS["zone4_judges"] += 1
    REQUEST_COUNTS["total"] += 1
    try:
        provider = get_embedded_provider()
        import numpy as np
        emb = np.array(req.action_embedding, dtype=np.float32) if req.action_embedding else None

        res = provider.judge(
            step0_prompt=req.step0_prompt,
            untrusted_context=req.untrusted_context,
            proposed_action=req.proposed_action,
            action_embedding=emb,
            untrusted_embeddings=req.untrusted_embeddings,
            risk_scale=req.risk_scale or 1.0
        )
        res.provider = "sidecar_http"
        return res
    except Exception as e:
        logger.error(f"[SidecarServer] Error in /v1/zone4/judge: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# CLI RUNNER
# ============================================================================

def start_sidecar(host: str = "0.0.0.0", port: int = 8090, reload: bool = False) -> None:
    """Pre-warms local ONNX models and launches the HTTP sidecar server."""
    logger.info(f"🚀 [Causant Sidecar] Pre-warming models on host {host}:{port}...")
    provider = get_embedded_provider()
    provider._get_model_manager()
    logger.info("✅ [Causant Sidecar] Pre-warm complete. Starting HTTP server.")
    uvicorn.run("causant.sidecar_server:app", host=host, port=port, reload=reload)


def main():
    parser = argparse.ArgumentParser(description="Run Causant Neural Sidecar Server")
    parser.add_argument("--host", default="0.0.0.0", help="Binding host (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8090, help="Port to listen on (default 8090)")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload")
    args = parser.parse_args()
    start_sidecar(host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()

