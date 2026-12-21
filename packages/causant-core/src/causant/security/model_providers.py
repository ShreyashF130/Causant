"""
Pluggable BYO-Model Security Provider Interfaces & Adapters for Causant.

Allows enterprises to plug in custom fine-tuned classifiers or remote VPC
guardrail endpoints (vLLM, LlamaGuard, Azure Content Safety, AWS Bedrock
Guardrails, Google Model Armor) WITHOUT bypassing Causant's deterministic
IFC / FIDES / $CAUSANT_REF / RBAC / TOFU core.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Tuple, runtime_checkable

logger = logging.getLogger("causant.security.model_providers")


@runtime_checkable
class InjectionDetectorProvider(Protocol):
    """Protocol for pluggable prompt-injection / directive detector models."""

    provider_name: str
    model_id: str

    def score_text(self, text: str) -> Tuple[float, str]:
        """Returns `(risk_score_0_to_1, label_or_reason)`."""
        ...

    def score_batch(self, texts: Sequence[str]) -> List[Tuple[float, str]]:
        """Batch scores a sequence of texts, returning `(score, label)` per input."""
        ...


@runtime_checkable
class EmbeddingProvider(Protocol):
    """Protocol for pluggable semantic embedding models."""

    provider_name: str
    model_id: str

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        """Returns one float embedding vector per input text."""
        ...


class BaseInjectionDetector(ABC):
    """Optional ABC base class for injection detector providers."""

    provider_name: str = "custom"
    model_id: str = "custom-detector"

    @abstractmethod
    def score_text(self, text: str) -> Tuple[float, str]:
        raise NotImplementedError

    def score_batch(self, texts: Sequence[str]) -> List[Tuple[float, str]]:
        return [self.score_text(t) for t in texts]


class BaseEmbeddingProvider(ABC):
    """Optional ABC base class for embedding providers."""

    provider_name: str = "custom"
    model_id: str = "custom-embedder"

    @abstractmethod
    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        raise NotImplementedError


def _clamp_score(val: Any) -> float:
    try:
        f = float(val)
    except (TypeError, ValueError):
        return 0.0
    if f < 0.0:
        return 0.0
    if f > 1.0:
        return 1.0
    return f


class LocalONNXDetectorProvider(BaseInjectionDetector):
    """Default zero-config in-VPC adapter wrapping PyTorchFreeModelManager."""

    def __init__(self, model_manager: Any = None, model_id: str = "deberta-v3-injection-onnx"):
        self.provider_name = "causant-local-onnx"
        self.model_id = model_id
        self._mm = model_manager

    def _get_mm(self) -> Any:
        if self._mm is None:
            from causant.engine.model_manager import PyTorchFreeModelManager
            self._mm = PyTorchFreeModelManager()
        return self._mm

    def score_text(self, text: str) -> Tuple[float, str]:
        if not text:
            return 0.0, "CLEAN"
        score = _clamp_score(self._get_mm().evaluate_injection(text))
        label = "INJECTION" if score >= 0.72 else ("SUSPICIOUS" if score >= 0.35 else "CLEAN")
        return score, label

    def score_batch(self, texts: Sequence[str]) -> List[Tuple[float, str]]:
        if not texts:
            return []
        mm = self._get_mm()
        if hasattr(mm, "evaluate_injection_batch"):
            scores = mm.evaluate_injection_batch(list(texts))
            return [
                (
                    _clamp_score(s),
                    "INJECTION" if _clamp_score(s) >= 0.72 else ("SUSPICIOUS" if _clamp_score(s) >= 0.35 else "CLEAN"),
                )
                for s in scores
            ]
        return [self.score_text(t) for t in texts]


class LocalONNXEmbeddingProvider(BaseEmbeddingProvider):
    """Default zero-config in-VPC MiniLM embedding adapter wrapping PyTorchFreeModelManager."""

    def __init__(self, model_manager: Any = None, model_id: str = "minilm-embedding-onnx"):
        self.provider_name = "causant-local-onnx"
        self.model_id = model_id
        self._mm = model_manager

    def _get_mm(self) -> Any:
        if self._mm is None:
            from causant.engine.model_manager import PyTorchFreeModelManager
            self._mm = PyTorchFreeModelManager()
        return self._mm

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        mm = self._get_mm()
        out: List[List[float]] = []
        for t in texts:
            vec = mm.compute_embedding(t or "")
            out.append([float(x) for x in (vec.tolist() if hasattr(vec, "tolist") else vec)])
        return out


class CallableDetectorProvider(BaseInjectionDetector):
    """
    Wraps any enterprise Python callback (fine-tuned PyTorch/vLLM/LlamaGuard/
    Bedrock/Model Armor wrapper) as an InjectionDetectorProvider.

    The callback may return either:
      - `float` (score in `[0.0, 1.0]`), or
      - `tuple[float, str]` (`(score, label)`).
    """

    def __init__(
        self,
        fn: Callable[[str], Any],
        *,
        batch_fn: Optional[Callable[[Sequence[str]], Sequence[Any]]] = None,
        provider_name: str = "callable-byom",
        model_id: str = "custom-detector",
        fail_closed: bool = True,
    ):
        self._fn = fn
        self._batch_fn = batch_fn
        self.provider_name = provider_name
        self.model_id = model_id
        self.fail_closed = bool(fail_closed)

    @staticmethod
    def _normalize_result(res: Any) -> Tuple[float, str]:
        if isinstance(res, (tuple, list)) and len(res) >= 2:
            sc = _clamp_score(res[0])
            return sc, str(res[1])
        sc = _clamp_score(res)
        return sc, ("INJECTION" if sc >= 0.72 else ("SUSPICIOUS" if sc >= 0.35 else "CLEAN"))

    def score_text(self, text: str) -> Tuple[float, str]:
        if not text:
            return 0.0, "CLEAN"
        try:
            return self._normalize_result(self._fn(text))
        except Exception as exc:
            logger.warning("[CallableDetectorProvider:%s] Error: %s", self.provider_name, exc)
            if self.fail_closed:
                return 1.0, f"PROVIDER_ERROR_FAIL_CLOSED:{type(exc).__name__}"
            return 0.0, f"PROVIDER_ERROR:{type(exc).__name__}"

    def score_batch(self, texts: Sequence[str]) -> List[Tuple[float, str]]:
        if not texts:
            return []
        if self._batch_fn is not None:
            try:
                raw_results = list(self._batch_fn(texts))
                return [self._normalize_result(r) for r in raw_results]
            except Exception as exc:
                logger.warning("[CallableDetectorProvider:%s] Batch error: %s", self.provider_name, exc)
                if self.fail_closed:
                    return [(1.0, f"PROVIDER_ERROR_FAIL_CLOSED:{type(exc).__name__}") for _ in texts]
                return [(0.0, f"PROVIDER_ERROR:{type(exc).__name__}") for _ in texts]
        return [self.score_text(t) for t in texts]


class CallableEmbeddingProvider(BaseEmbeddingProvider):
    """Wraps any enterprise Python embedding callable."""

    def __init__(
        self,
        fn: Callable[[Sequence[str]], Sequence[Sequence[float]]],
        *,
        provider_name: str = "callable-byom",
        model_id: str = "custom-embedder",
    ):
        self._fn = fn
        self.provider_name = provider_name
        self.model_id = model_id

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        if not texts:
            return []
        raw = self._fn(texts)
        return [[float(x) for x in vec] for vec in raw]


class HTTPGuardrailProvider(BaseInjectionDetector):
    """
    Generic sync/async HTTP JSON guardrail adapter for private vLLM,
    Azure Content Safety, AWS Bedrock Guardrails, or Google Model Armor endpoints.

    Supports strict timeout, optional bearer/custom headers, and fail-closed
    or fallback-to-local-ONNX behavior on outage.
    """

    def __init__(
        self,
        endpoint_url: str,
        *,
        provider_name: str = "http-guardrail",
        model_id: str = "remote-guardrail",
        timeout_seconds: float = 1.5,
        headers: Optional[Dict[str, str]] = None,
        fail_closed: bool = True,
        fallback_provider: Optional[InjectionDetectorProvider] = None,
        score_field: str = "score",
        label_field: str = "label",
    ):
        self.endpoint_url = endpoint_url
        self.provider_name = provider_name
        self.model_id = model_id
        self.timeout_seconds = max(0.05, float(timeout_seconds))
        self.headers = dict(headers or {})
        self.fail_closed = bool(fail_closed)
        self.fallback_provider = fallback_provider
        self.score_field = score_field
        self.label_field = label_field

    def _parse_response(self, payload: Any) -> Tuple[float, str]:
        if isinstance(payload, dict):
            if self.score_field in payload:
                sc = _clamp_score(payload.get(self.score_field))
                lbl = str(payload.get(self.label_field) or ("INJECTION" if sc >= 0.72 else "CLEAN"))
                return sc, lbl
            if isinstance(payload.get("scores"), list) and payload["scores"]:
                sc = _clamp_score(payload["scores"][0])
                return sc, ("INJECTION" if sc >= 0.72 else "CLEAN")
        return 0.0, "UNPARSED_RESPONSE"

    def _handle_failure(self, text: str, exc: Exception) -> Tuple[float, str]:
        logger.warning("[HTTPGuardrailProvider:%s] Request failed: %s", self.provider_name, exc)
        if self.fallback_provider is not None:
            return self.fallback_provider.score_text(text)
        if self.fail_closed:
            return 1.0, f"GUARDRAIL_UNAVAILABLE_FAIL_CLOSED:{type(exc).__name__}"
        return 0.0, f"GUARDRAIL_UNAVAILABLE:{type(exc).__name__}"

    def score_text(self, text: str) -> Tuple[float, str]:
        if not text:
            return 0.0, "CLEAN"
        body = json.dumps({"text": text, "model": self.model_id}).encode("utf-8")
        req_headers = {"Content-Type": "application/json", **self.headers}
        req = urllib.request.Request(self.endpoint_url, data=body, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return self._parse_response(data)
        except Exception as exc:
            return self._handle_failure(text, exc)

    def score_batch(self, texts: Sequence[str]) -> List[Tuple[float, str]]:
        if not texts:
            return []
        body = json.dumps({"texts": list(texts), "model": self.model_id}).encode("utf-8")
        req_headers = {"Content-Type": "application/json", **self.headers}
        req = urllib.request.Request(self.endpoint_url, data=body, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and isinstance(data.get("results"), list) and len(data["results"]) == len(texts):
                return [self._parse_response(item) for item in data["results"]]
            if isinstance(data, dict) and isinstance(data.get("scores"), list) and len(data["scores"]) == len(texts):
                return [
                    (_clamp_score(s), "INJECTION" if _clamp_score(s) >= 0.72 else "CLEAN")
                    for s in data["scores"]
                ]
        except Exception as exc:
            logger.warning("[HTTPGuardrailProvider:%s] Batch request failed: %s", self.provider_name, exc)
            if self.fallback_provider is not None:
                return self.fallback_provider.score_batch(texts)
            if self.fail_closed:
                return [(1.0, f"GUARDRAIL_UNAVAILABLE_FAIL_CLOSED:{type(exc).__name__}") for _ in texts]
        return [self.score_text(t) for t in texts]

    async def score_text_async(self, text: str) -> Tuple[float, str]:
        if not text:
            return 0.0, "CLEAN"
        try:
            import httpx  # type: ignore

            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.post(
                    self.endpoint_url,
                    json={"text": text, "model": self.model_id},
                    headers={"Content-Type": "application/json", **self.headers},
                )
                resp.raise_for_status()
                return self._parse_response(resp.json())
        except Exception as exc:
            return self._handle_failure(text, exc)


__all__ = [
    "InjectionDetectorProvider",
    "EmbeddingProvider",
    "BaseInjectionDetector",
    "BaseEmbeddingProvider",
    "LocalONNXDetectorProvider",
    "LocalONNXEmbeddingProvider",
    "CallableDetectorProvider",
    "CallableEmbeddingProvider",
    "HTTPGuardrailProvider",
]
