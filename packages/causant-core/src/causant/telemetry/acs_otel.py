"""
OWASP ACS v0.1.1 Disposition Adapter & PII-Redacted OpenTelemetry GenAI Telemetry.

Maps every Causant `PEPDecision` to the 5 standard OWASP ACS v0.1.1 dispositions:
  - ALLOW
  - DENY
  - MODIFY  ($CAUSANT_REF / MINIM redaction / Guillotine masking)
  - ASK     (HITL / REQUIRE_APPROVAL)
  - DEFER   (async / queued review)

Emits structured, secret/PII-redacted OpenTelemetry GenAI semantic-convention
spans to an in-memory buffer, optional JSONL file, and optional OTLP/OTel SDK
tracer (zero mandatory external OTel collector required locally).
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Deque, Dict, List, Optional, Sequence

ACS_VERSION = "0.1.1"


class ACSDisposition(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    MODIFY = "MODIFY"
    ASK = "ASK"
    DEFER = "DEFER"


_REDACT_PATTERNS = (
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "[REDACTED_IBAN]"),
    (re.compile(r"(?<![0-9a-fA-F\-])(?:\d{4}[ \-]){3}\d{4}(?![0-9a-fA-F\-])|\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14})\b"), "[REDACTED_CARD]"),
    (re.compile(r"\b(?:sk-[a-zA-Z0-9_\-]{12,}|ghp_[a-zA-Z0-9]{16,}|AKIA[A-Z0-9]{16}|AIza[a-zA-Z0-9_\-]{30,40}|xox[baprs]-[a-zA-Z0-9_\-]{12,}|causant_sec_[a-zA-Z0-9]{12,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:Bearer\s+[A-Za-z0-9\-._~+/]{16,}=*|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"-----BEGIN (?:[A-Z0-9_\-]+ )?PRIVATE KEY-----[\s\S]{0,2000}?-----END (?:[A-Z0-9_\-]+ )?PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
)


def redact_sensitive_text(value: Any) -> Any:
    """Redacts raw SSNs, IBANs, card numbers, API keys, OAuth tokens, and private keys."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value
        for pat, repl in _REDACT_PATTERNS:
            text = pat.sub(repl, text)
        return text
    if isinstance(value, dict):
        return {str(k): redact_sensitive_text(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_sensitive_text(v) for v in value]
    return value


def map_pep_decision_to_acs(decision: Any) -> ACSDisposition:
    """Maps a `PEPDecision` (or status/action string) to OWASP ACS v0.1.1 disposition."""
    if decision is None:
        return ACSDisposition.ALLOW
    if isinstance(decision, str):
        s = decision.strip().upper()
    else:
        act = str(getattr(decision, "action", "") or "").strip().upper()
        st = str(getattr(decision, "status", "") or "").strip().upper()
        if st in ("DEFER", "DEFERRED", "QUEUED") or act in ("DEFER", "DEFERRED", "QUEUED"):
            return ACSDisposition.DEFER
        if st in ("HITL", "REQUIRE_APPROVAL", "ASK") or act in ("REQUIRE_APPROVAL", "HITL", "ASK"):
            return ACSDisposition.ASK
        if st in ("MASK", "MODIFY", "REDACTED") or act in ("MASK", "MODIFY", "REDACTED"):
            return ACSDisposition.MODIFY
        if st in ("BLOCK", "DENY") or act in ("DENY", "BLOCK"):
            return ACSDisposition.DENY
        return ACSDisposition.ALLOW

    if s in ("DEFER", "DEFERRED", "QUEUED"):
        return ACSDisposition.DEFER
    if s in ("HITL", "REQUIRE_APPROVAL", "ASK"):
        return ACSDisposition.ASK
    if s in ("MASK", "MODIFY", "REDACTED"):
        return ACSDisposition.MODIFY
    if s in ("BLOCK", "DENY"):
        return ACSDisposition.DENY
    return ACSDisposition.ALLOW


@dataclass
class ACSEnvelope:
    """OWASP ACS v0.1.1 standardized policy decision envelope."""

    acs_version: str = ACS_VERSION
    disposition: str = ACSDisposition.ALLOW.value
    trace_id: str = ""
    span_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    tool_name: str = ""
    violation_code: Optional[str] = None
    reason: str = ""
    owasp_asi_codes: List[str] = field(default_factory=list)
    principal_id: str = ""
    delegation_chain: List[str] = field(default_factory=list)
    policy_version: str = "2.0.0"
    latency_ms: float = 0.0
    timestamp: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return redact_sensitive_text(asdict(self))


def build_acs_envelope(
    decision: Any = None,
    *,
    status: Optional[str] = None,
    action: Optional[str] = None,
    violation_code: Optional[str] = None,
    reason: Optional[str] = None,
    owasp_asi_codes: Optional[Sequence[str]] = None,
    trace_id: str = "",
    tool_name: str = "",
    principal_id: str = "",
    delegation_chain: Optional[Sequence[str]] = None,
    policy_version: str = "2.0.0",
    latency_ms: float = 0.0,
    metadata: Optional[Dict[str, Any]] = None,
) -> ACSEnvelope:
    disp_source: Any = decision
    if disp_source is None:
        disp_source = action or status or ("DENY" if violation_code else "ALLOW")
    disp = map_pep_decision_to_acs(disp_source)
    v_code = violation_code if violation_code is not None else (
        None if isinstance(decision, str) or decision is None else getattr(decision, "violation_code", None)
    )
    eff_reason = reason if reason is not None else (
        "" if isinstance(decision, str) or decision is None else str(getattr(decision, "reason", "") or "")
    )
    eff_asi = list(owasp_asi_codes) if owasp_asi_codes is not None else (
        [] if isinstance(decision, str) or decision is None else list(getattr(decision, "owasp_asi_codes", None) or [])
    )
    return ACSEnvelope(
        acs_version=ACS_VERSION,
        disposition=disp.value,
        trace_id=str(trace_id or ""),
        tool_name=str(tool_name or ""),
        violation_code=v_code,
        reason=str(redact_sensitive_text(eff_reason)),
        owasp_asi_codes=[str(c) for c in eff_asi],
        principal_id=str(principal_id or ""),
        delegation_chain=[str(x) for x in (delegation_chain or ())],
        policy_version=str(policy_version),
        latency_ms=round(float(latency_ms), 4),
        metadata=redact_sensitive_text(dict(metadata or {})),
    )


def build_otel_genai_span(
    decision: Any = None,
    *,
    operation_name: str = "causant.pep.evaluate",
    agent_name: Optional[str] = None,
    agent_id: Optional[str] = None,
    status: Optional[str] = None,
    action: Optional[str] = None,
    violation_code: Optional[str] = None,
    reason: Optional[str] = None,
    owasp_asi_codes: Optional[Sequence[str]] = None,
    provider_name: str = "causant-local-onnx",
    request_model: str = "deberta-v3-injection-onnx",
    trace_id: str = "",
    tool_name: str = "",
    principal_id: str = "",
    delegation_chain: Optional[Sequence[str]] = None,
    policy_version: str = "2.0.0",
    latency_ms: float = 0.0,
    extra_attributes: Optional[Dict[str, Any]] = None,
    **extra_kwargs: Any,
) -> Dict[str, Any]:
    """Builds a PII/secret-redacted OpenTelemetry GenAI semantic-convention span record."""
    eff_agent = str(agent_name or agent_id or "unknown_agent")
    env = build_acs_envelope(
        decision,
        status=status,
        action=action,
        violation_code=violation_code,
        reason=reason,
        owasp_asi_codes=owasp_asi_codes,
        trace_id=trace_id,
        tool_name=tool_name,
        principal_id=principal_id,
        delegation_chain=delegation_chain,
        policy_version=policy_version,
        latency_ms=latency_ms,
    )
    attrs: Dict[str, Any] = {
        "gen_ai.operation.name": str(operation_name),
        "gen_ai.agent.name": eff_agent,
        "gen_ai.provider.name": str(provider_name),
        "gen_ai.request.model": str(request_model),
        "causant.acs.version": ACS_VERSION,
        "causant.acs.disposition": env.disposition,
        "causant.owasp.asi_codes": list(env.owasp_asi_codes),
        "causant.principal.id": str(principal_id or ""),
        "causant.delegation.chain": [str(x) for x in (delegation_chain or ())],
        "causant.trace.id": str(trace_id or ""),
        "causant.policy.version": str(policy_version),
        "causant.latency_ms": round(float(latency_ms), 4),
    }
    if tool_name:
        attrs["causant.tool.name"] = str(tool_name)
    if env.violation_code:
        attrs["causant.violation.code"] = str(env.violation_code)
    if env.reason:
        attrs["causant.reason"] = env.reason
    if extra_attributes:
        for k, v in extra_attributes.items():
            attrs[str(k)] = redact_sensitive_text(v)
    if extra_kwargs:
        for k, v in extra_kwargs.items():
            attrs[str(k)] = redact_sensitive_text(v)
    return {
        "name": f"{operation_name}:{tool_name}" if tool_name else operation_name,
        "trace_id": env.trace_id,
        "span_id": env.span_id,
        "timestamp": env.timestamp,
        "attributes": redact_sensitive_text(attrs),
    }


class ACSTelemetryEmitter:
    """Thread-safe exporter storing redacted ACS/OTel GenAI spans in RAM, JSONL, and optional OTel SDK."""

    def __init__(self, max_spans: int = 5000, jsonl_path: Optional[str] = None):
        self._lock = threading.Lock()
        self._spans: Deque[Dict[str, Any]] = deque(maxlen=max_spans)
        self.jsonl_path = jsonl_path

    def emit(self, span: Dict[str, Any]) -> Dict[str, Any]:
        safe_span = redact_sensitive_text(span)
        with self._lock:
            self._spans.append(safe_span)
        if self.jsonl_path:
            try:
                os.makedirs(os.path.dirname(os.path.abspath(self.jsonl_path)), exist_ok=True)
                with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(safe_span, separators=(",", ":"), default=str) + "\n")
            except Exception:
                pass
        # Optional live OpenTelemetry SDK export (no-op if opentelemetry is not installed)
        try:
            from opentelemetry import trace as otel_trace  # type: ignore

            tracer = otel_trace.get_tracer("causant.acs", ACS_VERSION)
            with tracer.start_as_current_span(safe_span.get("name", "causant.acs")) as otel_span:
                for k, v in (safe_span.get("attributes") or {}).items():
                    if isinstance(v, (str, int, float, bool)):
                        otel_span.set_attribute(k, v)
                    elif isinstance(v, list):
                        otel_span.set_attribute(k, [str(x) for x in v])
        except Exception:
            pass
        return safe_span

    def snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._spans)

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()


_GLOBAL_ACS_EMITTER = ACSTelemetryEmitter()


def get_acs_emitter() -> ACSTelemetryEmitter:
    return _GLOBAL_ACS_EMITTER


def emit_acs_otel_span(
    decision: Any = None,
    emitter: Optional[ACSTelemetryEmitter] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    span = build_otel_genai_span(decision, **kwargs)
    return (emitter or _GLOBAL_ACS_EMITTER).emit(span)


__all__ = [
    "ACS_VERSION",
    "ACSDisposition",
    "ACSEnvelope",
    "ACSTelemetryEmitter",
    "build_acs_envelope",
    "build_otel_genai_span",
    "emit_acs_otel_span",
    "get_acs_emitter",
    "map_pep_decision_to_acs",
    "redact_sensitive_text",
]
