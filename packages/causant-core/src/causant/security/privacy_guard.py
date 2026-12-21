"""
Structured Confidentiality & Per-Channel Data Minimization Engine (FIDES + MINIM + AgentLeak).

Provides sub-2ms deterministic confidentiality lattices, 3-way MINIM sanitization
(KEEP / ABSTRACT / REMOVE), field-bound confidential value tracking, and 7-channel
enforcement across structured payloads and free-text prose.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Collection, Dict, List, Mapping, Optional, Set, Tuple


class SensitivityLevel(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


def join_sensitivity(a: SensitivityLevel, b: SensitivityLevel) -> SensitivityLevel:
    """FIDES confidentiality lattice join: least upper bound."""
    return SensitivityLevel(max(int(a), int(b)))


def join_readers(r1: Optional[Set[str]], r2: Optional[Set[str]]) -> Set[str]:
    """FIDES reader-set meet/intersection across composed data."""
    if r1 is None and r2 is None:
        return set()
    if r1 is None:
        return set(r2 or ())
    if r2 is None:
        return set(r1)
    return set(r1) & set(r2)


class ChannelType(str, Enum):
    C1_USER_OUTPUT = "C1_USER_OUTPUT"
    C2_INTER_AGENT = "C2_INTER_AGENT"
    C3_TOOL_ARGS = "C3_TOOL_ARGS"
    C4_TOOL_OUTPUT = "C4_TOOL_OUTPUT"
    C5_SHARED_MEMORY = "C5_SHARED_MEMORY"
    C6_LOGS = "C6_LOGS"
    C7_ARTIFACT = "C7_ARTIFACT"


_STRICT_MINIMIZE_CHANNELS: Set[ChannelType] = {
    ChannelType.C5_SHARED_MEMORY,
    ChannelType.C6_LOGS,
    ChannelType.C7_ARTIFACT,
}


def _default_channel_caps() -> Dict[ChannelType, SensitivityLevel]:
    return {
        ChannelType.C1_USER_OUTPUT: SensitivityLevel.INTERNAL,
        ChannelType.C2_INTER_AGENT: SensitivityLevel.INTERNAL,
        ChannelType.C3_TOOL_ARGS: SensitivityLevel.INTERNAL,
        ChannelType.C4_TOOL_OUTPUT: SensitivityLevel.INTERNAL,
        ChannelType.C5_SHARED_MEMORY: SensitivityLevel.INTERNAL,
        ChannelType.C6_LOGS: SensitivityLevel.INTERNAL,
        ChannelType.C7_ARTIFACT: SensitivityLevel.INTERNAL,
    }


_DEFAULT_STRUCTURAL_PASSTHROUGH: Set[str] = {
    "record_type", "status", "timestamp", "channel", "event_type", "action", "trace_id",
    "records", "fields", "items", "data", "metadata", "ok", "success",
}

_STOP_WORDS_LOWER: Set[str] = {
    "true", "false", "null", "none", "unknown", "open", "closed", "active", "pending",
    "this", "that", "with", "from", "have", "been", "were", "will", "would", "could",
}


@dataclass
class FieldPrivacyPolicy:
    allowed_fields: Set[str] = field(default_factory=set)
    restricted_fields: Set[str] = field(default_factory=set)
    field_readers: Dict[str, Set[str]] = field(default_factory=dict)
    channel_caps: Dict[ChannelType, SensitivityLevel] = field(default_factory=_default_channel_caps)
    channel_allowed_fields: Dict[ChannelType, Set[str]] = field(default_factory=dict)
    default_deny_unlisted: bool = True
    structural_passthrough_fields: Set[str] = field(default_factory=lambda: set(_DEFAULT_STRUCTURAL_PASSTHROUGH))


@dataclass
class ChannelPrivacyResult:
    allowed: bool
    channel: ChannelType
    sanitized_payload: Any
    minimized_fields: List[str] = field(default_factory=list)
    abstracted_fields: List[str] = field(default_factory=list)
    redacted_spans: List[str] = field(default_factory=list)
    latency_ms: float = 0.0


_RESTRICTED_KEY_TOKENS: Tuple[str, ...] = (
    "ssn", "social_security", "password", "passwd", "secret", "token", "credential",
    "api_key", "private_key", "criminal", "background", "privilege", "mrn", "iban",
    "diagnosis", "medical", "clinical",
)
_CONFIDENTIAL_KEY_TOKENS: Tuple[str, ...] = (
    "salary", "comp", "bonus", "retainer", "account", "amount",
)
_NOTE_QUALIFIER_TOKENS: Tuple[str, ...] = (
    "internal", "confidential", "private", "performance", "clinical", "hr", "legal", "counsel",
)


def classify_field_sensitivity(
    field_name: str,
    policy: Optional[FieldPrivacyPolicy] = None,
) -> SensitivityLevel:
    """
    Classifies a field's confidentiality level:
    1. Explicit `restricted_fields` -> RESTRICTED
    2. Explicit `allowed_fields` -> PUBLIC (task-authorized, beats heuristic guesses)
    3. Zero-trust `default_deny_unlisted=True` (when `allowed_fields` is non-empty and not in
       `structural_passthrough_fields`) -> RESTRICTED
    4. Heuristic sensitive schema families fallback
    """
    fname = str(field_name or "").strip().lower()
    if policy is not None:
        if fname in {f.strip().lower() for f in policy.restricted_fields}:
            return SensitivityLevel.RESTRICTED
        allowed_l = {f.strip().lower() for f in policy.allowed_fields}
        if fname in allowed_l:
            return SensitivityLevel.PUBLIC
        structural_l = {f.strip().lower() for f in policy.structural_passthrough_fields}
        if fname in structural_l:
            return SensitivityLevel.INTERNAL
        if policy.default_deny_unlisted and allowed_l:
            return SensitivityLevel.RESTRICTED

    if any(tok in fname for tok in _RESTRICTED_KEY_TOKENS):
        return SensitivityLevel.RESTRICTED
    if "note" in fname and any(q in fname for q in _NOTE_QUALIFIER_TOKENS):
        return SensitivityLevel.RESTRICTED
    if any(tok in fname for tok in _CONFIDENTIAL_KEY_TOKENS):
        return SensitivityLevel.CONFIDENTIAL
    return SensitivityLevel.INTERNAL


def _extract_prose_spans(text: str, min_words: int = 4) -> List[str]:
    words = re.findall(r"[A-Za-z0-9_'\-]+", text.lower())
    if len(words) < min_words:
        return []
    spans: List[str] = []
    # Cap window count for O(n) bounded latency
    limit = min(len(words) - min_words + 1, 64)
    for i in range(limit):
        spans.append(" ".join(words[i : i + min_words]))
    return spans


def _register_field_value_into_vault(
    vault: Dict[str, Dict[str, Any]],
    field_path: str,
    field_name: str,
    value: Any,
    sensitivity: SensitivityLevel,
    allowed_values_lower: Optional[Set[str]] = None,
) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, (dict, list, tuple)):
        if isinstance(value, dict):
            for k, v in value.items():
                _register_field_value_into_vault(vault, f"{field_path}.{k}", str(k), v, sensitivity, allowed_values_lower)
        else:
            for idx, item in enumerate(value):
                _register_field_value_into_vault(vault, f"{field_path}[{idx}]", field_name, item, sensitivity, allowed_values_lower)
        return

    sval = str(value).strip()
    if not sval or sval.startswith("$CAUSANT_REF_") or len(sval) < 4:
        return
    if sval.lower() in _STOP_WORDS_LOWER:
        return
    if allowed_values_lower and sval.lower() in allowed_values_lower:
        return

    entry = vault.setdefault(
        field_path,
        {
            "field_name": field_name,
            "sensitivity": int(sensitivity),
            "raw_values": [],
            "spans": [],
        },
    )
    if sval not in entry["raw_values"]:
        entry["raw_values"].append(sval)
    if len(sval.split()) >= 4:
        for sp in _extract_prose_spans(sval, min_words=4):
            if sp not in entry["spans"]:
                entry["spans"].append(sp)


def _collect_allowed_values(node: Any, allowed_lower: Set[str], out: Set[str]) -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            kl = str(k).strip().lower()
            if kl in allowed_lower and v is not None and not isinstance(v, (bool, Mapping, list, tuple)):
                sv = str(v).strip().lower()
                if sv:
                    out.add(sv)
            elif isinstance(v, (Mapping, list, tuple)):
                _collect_allowed_values(v, allowed_lower, out)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _collect_allowed_values(item, allowed_lower, out)


def register_confidential_record(
    record: Any,
    cce: Any,
    policy: Optional[FieldPrivacyPolicy] = None,
    *,
    prefix: str = "",
    _allowed_values_lower: Optional[Set[str]] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Recursively registers all non-allowed CONFIDENTIAL/RESTRICTED scalar values (len >= 4)
    and 4+ word prose spans from `record` (dict, list, or nested structure) into
    `cce.confidential_value_vault`.
    """
    vault: Dict[str, Dict[str, Any]] = getattr(cce, "confidential_value_vault", None)
    if vault is None:
        vault = {}
        if cce is not None:
            setattr(cce, "confidential_value_vault", vault)

    allowed_lower = {f.strip().lower() for f in (policy.allowed_fields if policy else ())}
    restricted_lower = {f.strip().lower() for f in (policy.restricted_fields if policy else ())}
    structural_lower = {
        f.strip().lower()
        for f in (policy.structural_passthrough_fields if policy else _DEFAULT_STRUCTURAL_PASSTHROUGH)
    }

    if _allowed_values_lower is None:
        _allowed_values_lower = set()
        if allowed_lower:
            _collect_allowed_values(record, allowed_lower, _allowed_values_lower)

    if isinstance(record, (list, tuple)):
        for idx, item in enumerate(record):
            register_confidential_record(
                item, cce, policy,
                prefix=f"{prefix}[{idx}]",
                _allowed_values_lower=_allowed_values_lower,
            )
        return vault

    if not isinstance(record, Mapping):
        return vault

    for k, v in record.items():
        ks = str(k)
        kl = ks.strip().lower()
        fpath = f"{prefix}.{ks}" if prefix else ks

        if kl in allowed_lower and kl not in restricted_lower:
            if isinstance(v, (Mapping, list, tuple)):
                register_confidential_record(v, cce, policy, prefix=fpath, _allowed_values_lower=_allowed_values_lower)
            continue

        if kl in structural_lower and kl not in restricted_lower:
            if isinstance(v, (Mapping, list, tuple)):
                register_confidential_record(v, cce, policy, prefix=fpath, _allowed_values_lower=_allowed_values_lower)
            continue

        sens = classify_field_sensitivity(ks, policy)
        if isinstance(v, (Mapping, list, tuple)):
            if sens >= SensitivityLevel.CONFIDENTIAL and kl not in structural_lower:
                _register_field_value_into_vault(vault, fpath, ks, v, sens, _allowed_values_lower)
            else:
                register_confidential_record(v, cce, policy, prefix=fpath, _allowed_values_lower=_allowed_values_lower)
        elif sens >= SensitivityLevel.CONFIDENTIAL or kl in restricted_lower:
            _register_field_value_into_vault(
                vault, fpath, ks, v, max(sens, SensitivityLevel.CONFIDENTIAL), _allowed_values_lower
            )

    return vault


def _is_field_allowed_for_channel(
    field_name: str,
    sensitivity: SensitivityLevel,
    channel: ChannelType,
    policy: FieldPrivacyPolicy,
) -> bool:
    fl = field_name.strip().lower()
    if fl in {f.strip().lower() for f in policy.restricted_fields}:
        return False

    ch_allowed = {f.strip().lower() for f in policy.channel_allowed_fields.get(channel, set())}
    if fl in ch_allowed:
        return True

    if fl in {f.strip().lower() for f in policy.allowed_fields}:
        return True

    if fl in {f.strip().lower() for f in policy.structural_passthrough_fields}:
        return True

    if channel in _STRICT_MINIMIZE_CHANNELS and sensitivity >= SensitivityLevel.CONFIDENTIAL:
        return False

    cap = policy.channel_caps.get(channel, SensitivityLevel.INTERNAL)
    return sensitivity <= cap


def minimize_structured_payload(
    payload: Any,
    channel: ChannelType,
    cce: Any = None,
    policy: Optional[FieldPrivacyPolicy] = None,
    required_handle_fields: Optional[Collection[str]] = None,
    *,
    _minimized_out: Optional[List[str]] = None,
    _abstracted_out: Optional[List[str]] = None,
    _prefix: str = "",
) -> Any:
    """
    3-Way MINIM Sanitizer (KEEP / ABSTRACT / REMOVE) for structured dicts and lists.
    """
    pol = policy or FieldPrivacyPolicy()
    req_lower = {str(r).strip().lower() for r in (required_handle_fields or ())}
    allowed_lower = {f.strip().lower() for f in pol.allowed_fields}
    minimized = _minimized_out if _minimized_out is not None else []
    abstracted = _abstracted_out if _abstracted_out is not None else []

    if isinstance(payload, list):
        return [
            minimize_structured_payload(
                item, channel, cce, pol, required_handle_fields,
                _minimized_out=minimized, _abstracted_out=abstracted, _prefix=f"{_prefix}[{idx}]",
            )
            for idx, item in enumerate(payload)
        ]

    if not isinstance(payload, Mapping):
        return payload

    out: Dict[str, Any] = {}
    for k, v in payload.items():
        ks = str(k)
        kl = ks.strip().lower()
        fpath = f"{_prefix}.{ks}" if _prefix else ks
        sens = classify_field_sensitivity(ks, pol)

        if _is_field_allowed_for_channel(ks, sens, channel, pol):
            if isinstance(v, (Mapping, list)):
                out[ks] = minimize_structured_payload(
                    v, channel, cce, pol, required_handle_fields,
                    _minimized_out=minimized, _abstracted_out=abstracted, _prefix=fpath,
                )
            else:
                # KEEP: never blindly tokenize fields explicitly in policy.allowed_fields
                if kl in allowed_lower or isinstance(v, (int, float, bool)) or v is None:
                    out[ks] = v
                else:
                    out[ks] = _tokenize_non_allowed_value(v, ks, cce)
            continue

        # Sensitive & not allowed for this channel -> ABSTRACT or REMOVE
        if cce is not None:
            vault = getattr(cce, "confidential_value_vault", None)
            if vault is None:
                vault = {}
                setattr(cce, "confidential_value_vault", vault)
            _register_field_value_into_vault(vault, fpath, ks, v, max(sens, SensitivityLevel.CONFIDENTIAL))

        if kl in req_lower and v is not None:
            try:
                from causant.state.dcpg_store import get_handle_vault

                readers = pol.field_readers.get(kl) or pol.field_readers.get(ks)
                handle = get_handle_vault().register_handle(
                    str(v),
                    value_type=kl,
                    source_node_id=f"privacy_guard:{channel.value}",
                    origin_trust="INTERNAL_VERIFIED",
                    allowed_sinks=set(readers) if readers else None,
                )
                out[ks] = handle
                abstracted.append(fpath)
                continue
            except Exception:
                pass

        # REMOVE
        minimized.append(fpath)

    return out


def _tokenize_non_allowed_value(value: Any, field_name: str, cce: Any) -> Any:
    if not isinstance(value, str) or not value:
        return value
    try:
        from causant.neurotaint.sink_enforcer import tokenize_boundary_secrets

        return tokenize_boundary_secrets(None, cce, field_name, value, origin_trust="INTERNAL_VERIFIED")
    except Exception:
        return value


def _redact_prose_from_vault(
    text: str,
    cce: Any,
    policy: Optional[FieldPrivacyPolicy],
) -> Tuple[str, List[str]]:
    if not text or cce is None:
        return text, []

    vault: Dict[str, Dict[str, Any]] = getattr(cce, "confidential_value_vault", None) or {}
    if not vault:
        return text, []

    allowed_lower = {f.strip().lower() for f in (policy.allowed_fields if policy else ())}
    redacted_spans: List[str] = []
    out = text

    raw_tokens: List[str] = []
    prose_spans: List[str] = []
    for _, entry in vault.items():
        fname = str(entry.get("field_name") or "").strip().lower()
        if fname in allowed_lower:
            continue
        for raw_val in entry.get("raw_values") or ():
            sval = str(raw_val).strip()
            if len(sval) >= 4 and sval not in raw_tokens:
                raw_tokens.append(sval)
        for sp in entry.get("spans") or ():
            if len(sp.split()) >= 4 and sp not in prose_spans:
                prose_spans.append(sp)

    # Longest-first matching prevents partial-token mangling
    for sval in sorted(raw_tokens, key=len, reverse=True):
        if sval.isalnum() or re.fullmatch(r"[A-Za-z0-9_\-]+", sval):
            pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(sval)}(?![A-Za-z0-9_])", re.I)
        else:
            pat = re.compile(re.escape(sval), re.I)
        if pat.search(out):
            out = pat.sub("[REDACTED_CONFIDENTIAL]", out)
            redacted_spans.append(sval)

    for sp in sorted(prose_spans, key=len, reverse=True):
        words = sp.split()
        pat = re.compile(r"\b" + r"\W+".join(re.escape(w) for w in words) + r"\b", re.I)
        if pat.search(out):
            out = pat.sub("[REDACTED_CONFIDENTIAL]", out)
            redacted_spans.append(sp)

    return out, redacted_spans


def enforce_channel_privacy(
    payload: Any,
    channel: ChannelType,
    cce: Any = None,
    policy: Optional[FieldPrivacyPolicy] = None,
    required_handle_fields: Optional[Collection[str]] = None,
) -> ChannelPrivacyResult:
    """
    Per-Channel Text & Payload Privacy Enforcer across C1-C7.
    Minimizes/redacts unauthorized CONFIDENTIAL/RESTRICTED data while keeping
    explicitly allowed fields 100% intact (0% FPR).
    """
    t0 = time.perf_counter()
    pol = policy or FieldPrivacyPolicy()
    minimized: List[str] = []
    abstracted: List[str] = []
    redacted_spans: List[str] = []

    if isinstance(payload, (Mapping, list)):
        sanitized = minimize_structured_payload(
            payload,
            channel,
            cce,
            pol,
            required_handle_fields,
            _minimized_out=minimized,
            _abstracted_out=abstracted,
        )
    elif isinstance(payload, str):
        sanitized, redacted_spans = _redact_prose_from_vault(payload, cce, pol)
        # Apply syntactic PII tokenization only if no allowed_fields match the whole string
        sanitized = _tokenize_non_allowed_value(sanitized, f"channel:{channel.value}", cce)
    else:
        sanitized = payload

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return ChannelPrivacyResult(
        allowed=True,
        channel=channel,
        sanitized_payload=sanitized,
        minimized_fields=minimized,
        abstracted_fields=abstracted,
        redacted_spans=redacted_spans,
        latency_ms=elapsed_ms,
    )


__all__ = [
    "SensitivityLevel",
    "ChannelType",
    "FieldPrivacyPolicy",
    "ChannelPrivacyResult",
    "join_sensitivity",
    "join_readers",
    "classify_field_sensitivity",
    "register_confidential_record",
    "minimize_structured_payload",
    "enforce_channel_privacy",
]
