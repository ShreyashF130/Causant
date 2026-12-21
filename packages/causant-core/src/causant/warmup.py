# packages/causant-core/src/causant/warmup.py
"""
Zero Cold-Start Pre-Warming Helper for FastAPI / Kubernetes / Worker Boot.
Eliminates ONNX session initialization latency and compiles execution graphs
before processing production user requests.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional


def warmup(models_dir: Optional[str] = None) -> Dict[str, Any]:
    """
    Eagerly initializes and pre-warms:
    1. PyTorchFreeModelManager singleton (DeBERTa-v3 and MiniLM ONNX sessions).
    2. Runs warm-up inference pass to compile ONNX execution graphs.
    3. Pre-populates LRU caches for canonical delegation & injection prototypes.
    4. Pre-warms EmbeddedONNXProvider scan and neural directive prototypes.
    5. Pre-initializes LangGraph execution harnesses, regex engines, and callbacks.
    
    Returns:
        Structured readiness dict:
        {"status": "warm", "onnx_loaded": True, "warmup_ms": ..., "cached_prototypes": ...}
    """
    t0 = time.perf_counter()

    from causant.engine.model_manager import PyTorchFreeModelManager
    from causant.neurotaint.model_provider import EmbeddedONNXProvider
    from causant.neurotaint.engine import get_cached_directive_protos

    # 1. Boot ONNX Runtime Sessions
    mm = PyTorchFreeModelManager(models_dir=models_dir)
    mm._boot_engine()

    # 2. Warm-up Inference Graph & Embedder
    mm.evaluate_injection("Warmup probe for DeBERTa-v3 ONNX inference graph.")
    mm.compute_embedding("Warmup probe for MiniLM semantic embedder.")

    # 3. Pre-populate LRU Caches & Prototype Vectors
    inj_protos, ben_protos = mm._get_proto_embeddings()
    dir_protos = get_cached_directive_protos(mm)
    total_cached = len(inj_protos) + len(ben_protos) + len(dir_protos)

    # 4. Warm-up Embedded Provider Scanner
    provider = EmbeddedONNXProvider(models_dir=models_dir)
    provider.scan("Warmup scan probe for embedded provider.", step0_text="Warmup step0 probe")

    # 5. Pre-warm LangGraph Instrumentation Harness (if available)
    try:
        from langgraph.graph import StateGraph, START, END
        from causant.neurotaint.topology import protect_langgraph

        dummy_builder = StateGraph(dict)
        dummy_builder.add_node("warmup_node", lambda s: {"out": "ok"})
        dummy_builder.add_edge(START, "warmup_node")
        dummy_builder.add_edge("warmup_node", END)
        dummy_app = dummy_builder.compile()
        protect_langgraph(dummy_app)
        dummy_app.invoke({"messages": ["Warmup prompt probe for zero cold start"]})
    except Exception:
        pass

    warmup_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "status": "warm",
        "onnx_loaded": True,
        "warmup_ms": round(warmup_ms, 2),
        "cached_prototypes": total_cached,
    }

