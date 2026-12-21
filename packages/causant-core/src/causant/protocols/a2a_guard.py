"""
A2A v1.0 Cryptographic Guard for Causant (ASI07 / ASI03 / Commerce Mandates).

Provides:
- JWS (RFC 7515) + Canonical JSON (RFC 8785) Signed Agent Card signing & verification
- Live `propagate_a2a_handoff` wrapper carrying compact < 1 KB `X-Causant-CCE` headers,
  stripping tainted peer-authority flags, and enforcing NIST Oct-2026 monotonic scope
  attenuation (`subject` = human principal, `actor_chain` = full agent lineage)
- Cross-delegation cumulative spend cap enforcement via `StateBackend`
- AP2-style cryptographic user-consent mandate verification on high-value tasks
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import time
import unicodedata
import uuid
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import jwt

from causant.protocols.mcp_guard import McpGuardError, validate_cimd_url

from causant.state.backend import (
    StateBackend,
    is_trace_revoked,
    register_trace_lineage,
    resolve_store_backend,
)
from causant.state.dcpg_store import (
    AgentIdentityRegistry,
    CausantContextEnvelope,
    CausantSecurityException,
    ToolCategoryBitmap,
    propagate_a2a_handoff,
)

logger = logging.getLogger("causant.protocols.a2a_guard")


class A2AGuardError(CausantSecurityException):
    """Raised when an A2A v1.0 AgentCard, handoff, spend cap, or AP2 mandate fails verification."""

    def __init__(self, message: str, violation_code: str = "A2A_GUARD_VIOLATION", details: Optional[Dict[str, Any]] = None):
        super().__init__(message, violation_code=violation_code, details=details or {})


def canonicalize_json_rfc8785(obj: Any) -> str:
    """Deterministic RFC 8785-style JSON canonicalization for cryptographic signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _strip_signature_fields(card: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in card.items() if k not in ("signatures", "jws", "signature")}


def sign_agent_card(
    agent_card: Dict[str, Any],
    signing_key: str,
    *,
    alg: str = "HS256",
    kid: Optional[str] = None,
    ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Signs an A2A v1.0 AgentCard using RFC 7515 JWS over RFC 8785 canonical JSON."""
    body = _strip_signature_fields(agent_card)
    canon_str = canonicalize_json_rfc8785(body)
    payload_sha256 = hashlib.sha256(canon_str.encode("utf-8")).hexdigest()
    claims: Dict[str, Any] = {
        "card_sha256": payload_sha256,
        "agent_id": body.get("name") or body.get("id") or "unknown",
        "iat": int(time.time()),
    }
    if ttl_seconds is not None:
        claims["exp"] = int(time.time()) + int(ttl_seconds)
    headers = {"kid": kid} if kid else None
    jws_compact = jwt.encode(claims, signing_key, algorithm=alg, headers=headers)
    signed = dict(body)
    signed["signatures"] = [
        {
            "protected": base64.urlsafe_b64encode(
                canonicalize_json_rfc8785({"alg": alg, "canon": "RFC8785", **({"kid": kid} if kid else {})}).encode("utf-8")
            ).decode("ascii").rstrip("="),
            "jws": jws_compact,
            "card_sha256": payload_sha256,
        }
    ]
    return signed


def verify_agent_card(
    agent_card: Dict[str, Any],
    verification_key: str,
    *,
    algorithms: Sequence[str] = ("HS256", "RS256", "ES256"),
) -> Dict[str, Any]:
    """
    Verifies an A2A v1.0 Signed Agent Card (RFC 7515 JWS + RFC 8785 canonical hash).
    Rejects unsigned, expired, or tampered AgentCards (ASI07).
    """
    if not isinstance(agent_card, dict):
        raise A2AGuardError("AgentCard must be a JSON object.", violation_code="A2A_AGENT_CARD_MALFORMED")

    sigs = agent_card.get("signatures")
    jws_compact = None
    if isinstance(sigs, list) and sigs and isinstance(sigs[0], dict):
        jws_compact = sigs[0].get("jws")
    elif isinstance(agent_card.get("jws"), str):
        jws_compact = agent_card.get("jws")

    if not jws_compact:
        raise A2AGuardError(
            "A2A_AGENT_CARD_UNSIGNED: Remote AgentCard is missing an RFC 7515 JWS signature.",
            violation_code="A2A_AGENT_CARD_SIGNATURE_INVALID",
            details={"owasp_asi_codes": ["ASI07"]},
        )

    try:
        claims = jwt.decode(jws_compact, verification_key, algorithms=list(algorithms))
    except jwt.PyJWTError as exc:
        raise A2AGuardError(
            f"A2A_AGENT_CARD_SIGNATURE_INVALID: JWS verification failed ({exc}).",
            violation_code="A2A_AGENT_CARD_SIGNATURE_INVALID",
            details={"owasp_asi_codes": ["ASI07"]},
        )

    body = _strip_signature_fields(agent_card)
    actual_sha256 = hashlib.sha256(canonicalize_json_rfc8785(body).encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_sha256, str(claims.get("card_sha256") or "")):
        raise A2AGuardError(
            "A2A_AGENT_CARD_TAMPERED: Canonical RFC 8785 AgentCard digest mismatch after JWS decode.",
            violation_code="A2A_AGENT_CARD_SIGNATURE_INVALID",
            details={"owasp_asi_codes": ["ASI07"]},
        )

    return body


def sign_ap2_consent_mandate(
    principal_id: str,
    max_amount_usd: float,
    allowed_targets: Sequence[str],
    secret_key: str,
    *,
    currency: str = "USD",
    ttl_seconds: int = 3600,
) -> Dict[str, Any]:
    """Creates an AP2-style cryptographic user-consent mandate for high-value commerce/agent tasks."""
    now = int(time.time())
    mandate = {
        "mandate_id": f"ap2_{uuid.uuid4().hex[:16]}",
        "principal_id": principal_id,
        "max_amount_usd": float(max_amount_usd),
        "currency": currency.upper(),
        "allowed_targets": sorted({str(t) for t in allowed_targets}),
        "issued_at": now,
        "expires_at": now + int(ttl_seconds),
    }
    canon = canonicalize_json_rfc8785(mandate)
    mandate["hmac_signature"] = hmac.new(
        secret_key.encode("utf-8"), canon.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return mandate


def verify_ap2_consent_mandate(
    mandate: Optional[Dict[str, Any]],
    *,
    amount_usd: float,
    target: str,
    secret_key: str,
    expected_principal: Optional[str] = None,
) -> Dict[str, Any]:
    """Verifies an AP2 user-consent mandate signature, expiry, target allowlist, and spend limit."""
    if not isinstance(mandate, dict):
        raise A2AGuardError(
            "AP2_CONSENT_MANDATE_MISSING: High-value operation requires a signed AP2 user-consent mandate.",
            violation_code="AP2_CONSENT_MANDATE_INVALID",
            details={"owasp_asi_codes": ["ASI03", "ASI09"]},
        )

    sig = str(mandate.get("hmac_signature") or "")
    body = {k: v for k, v in mandate.items() if k != "hmac_signature"}
    expected_sig = hmac.new(
        secret_key.encode("utf-8"),
        canonicalize_json_rfc8785(body).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not sig or not hmac.compare_digest(sig, expected_sig):
        raise A2AGuardError(
            "AP2_CONSENT_MANDATE_INVALID: Cryptographic mandate signature mismatch.",
            violation_code="AP2_CONSENT_MANDATE_INVALID",
            details={"owasp_asi_codes": ["ASI03"]},
        )

    if time.time() > float(mandate.get("expires_at", 0)):
        raise A2AGuardError(
            "AP2_CONSENT_MANDATE_EXPIRED: User consent mandate TTL has expired.",
            violation_code="AP2_CONSENT_MANDATE_EXPIRED",
        )

    if expected_principal and mandate.get("principal_id") != expected_principal:
        raise A2AGuardError(
            f"AP2_PRINCIPAL_MISMATCH: Mandate principal '{mandate.get('principal_id')}' != '{expected_principal}'.",
            violation_code="AP2_CONSENT_MANDATE_INVALID",
        )

    allowed_targets = set(mandate.get("allowed_targets") or ())
    if allowed_targets and target not in allowed_targets and "*" not in allowed_targets:
        raise A2AGuardError(
            f"AP2_TARGET_NOT_AUTHORIZED: Target '{target}' not covered by AP2 mandate {sorted(allowed_targets)}.",
            violation_code="AP2_CONSENT_MANDATE_INVALID",
        )

    max_amt = float(mandate.get("max_amount_usd", 0.0))
    if float(amount_usd) > max_amt:
        raise A2AGuardError(
            f"AP2_MANDATE_AMOUNT_EXCEEDED: Requested ${amount_usd:,.2f} exceeds mandate cap ${max_amt:,.2f}.",
            violation_code="AP2_MANDATE_AMOUNT_EXCEEDED",
        )

    return mandate


class A2AHandoffGuard:
    """
    Live A2A v1.0 Inter-Agent Handoff Guard:
    - Calls `propagate_a2a_handoff` enforcing monotonic attenuation + NIST Oct-2026
      subject/actor-chain separation
    - Strips tainted `framing_flags`
    - Tracks cumulative cross-delegation spend caps in `StateBackend`
    - Serializes compact < 1 KB `X-Causant-CCE` headers across HTTP boundaries
    """

    def __init__(
        self,
        *,
        secret_key: str,
        backend: Optional[StateBackend] = None,
        registry: Optional[AgentIdentityRegistry] = None,
        max_trace_spend_usd: float = 100_000.0,
    ):
        self.secret_key = secret_key
        self._backend = resolve_store_backend(backend)
        self.registry = registry
        self.max_trace_spend_usd = float(max_trace_spend_usd)

    def _record_and_check_spend(self, trace_id: str, spend_usd: float) -> float:
        if spend_usd <= 0:
            return float(self._backend.get(f"a2a_spend:{trace_id}") or 0.0)
        key = f"a2a_spend:{trace_id}"
        curr = float(self._backend.get(key) or 0.0)
        new_total = curr + float(spend_usd)
        if new_total > self.max_trace_spend_usd:
            raise A2AGuardError(
                f"A2A_CROSS_DELEGATION_SPEND_CAP_EXCEEDED: Cumulative spend ${new_total:,.2f} > ${self.max_trace_spend_usd:,.2f} for trace '{trace_id}'.",
                violation_code="A2A_SPEND_CAP_EXCEEDED",
                details={"trace_id": trace_id, "cumulative_spend_usd": new_total, "cap_usd": self.max_trace_spend_usd},
            )
        self._backend.set(key, new_total, ttl_seconds=86400.0)
        return new_total

    def prepare_outbound_handoff(
        self,
        sender_cce: CausantContextEnvelope,
        *,
        target_agent_id: str,
        receiver_allowed_bitmap: Union[int, List[str]] = (1 << 64) - 1,
        source_agent_id: Optional[str] = None,
        child_trace_id: Optional[str] = None,
        requested_spend_usd: float = 0.0,
        ap2_mandate: Optional[Dict[str, Any]] = None,
        high_value_threshold_usd: float = 10_000.0,
        enforce_registry: bool = False,
    ) -> Tuple[CausantContextEnvelope, Dict[str, str]]:
        revoked, rev_reason = is_trace_revoked(sender_cce.trace_id, backend=self._backend)
        if revoked:
            raise A2AGuardError(
                f"TRACE_REVOKED_KILL_SWITCH: Cannot delegate from revoked trace '{sender_cce.trace_id}' ({rev_reason}).",
                violation_code="TRACE_REVOKED_KILL_SWITCH",
            )

        if requested_spend_usd >= high_value_threshold_usd:
            verify_ap2_consent_mandate(
                ap2_mandate,
                amount_usd=requested_spend_usd,
                target=target_agent_id,
                secret_key=self.secret_key,
                expected_principal=sender_cce.principal_id,
            )

        self._record_and_check_spend(sender_cce.trace_id, requested_spend_usd)

        receiver_cce = propagate_a2a_handoff(
            sender_cce=sender_cce,
            receiver_agent_allowed_bitmap=receiver_allowed_bitmap,
            target_trace_id=child_trace_id,
            secret_key=self.secret_key,
            source_agent_id=source_agent_id,
            target_agent_id=target_agent_id,
            registry=self.registry,
            enforce_registry=enforce_registry,
        )

        # Strip peer-authority / orchestrator framing flags whenever tainted
        if receiver_cce.is_tainted:
            receiver_cce.framing_flags.clear()

        # NIST Oct-2026 subject/actor-chain metadata
        actor_chain = list(receiver_cce.delegation_chain)
        if target_agent_id and (not actor_chain or actor_chain[-1] != target_agent_id):
            actor_chain.append(target_agent_id)
        receiver_cce.delegation_chain = actor_chain
        receiver_cce.metadata = dict(receiver_cce.metadata or {})
        receiver_cce.metadata["nist_subject"] = sender_cce.principal_id
        receiver_cce.metadata["nist_actor_chain"] = actor_chain
        receiver_cce.sign(self.secret_key)

        if child_trace_id and child_trace_id != sender_cce.trace_id:
            register_trace_lineage(sender_cce.trace_id, child_trace_id, backend=self._backend)

        header_val = receiver_cce.to_header_value()
        headers = {
            "X-Causant-CCE": header_val,
            "X-Causant-Subject": sender_cce.principal_id,
            "X-Causant-Actor-Chain": " -> ".join(actor_chain),
        }
        return receiver_cce, headers

    def verify_inbound_handoff(
        self,
        headers: Dict[str, str],
        *,
        expected_actor: Optional[str] = None,
    ) -> CausantContextEnvelope:
        norm = {str(k).lower(): str(v) for k, v in headers.items()}
        raw_cce = norm.get("x-causant-cce")
        if not raw_cce:
            raise A2AGuardError(
                "Missing X-Causant-CCE header on inbound A2A handoff.",
                violation_code="A2A_MISSING_CCE_HEADER",
            )
        try:
            cce = CausantContextEnvelope.from_header_value(raw_cce, secret_key=self.secret_key)
        except Exception as exc:
            raise A2AGuardError(
                f"Invalid or tampered X-Causant-CCE envelope: {exc}",
                violation_code="A2A_INVALID_CCE_SIGNATURE",
            )

        revoked, rev_reason = is_trace_revoked(cce.trace_id, backend=self._backend)
        if revoked:
            raise A2AGuardError(
                f"TRACE_REVOKED_KILL_SWITCH: Inbound trace '{cce.trace_id}' revoked ({rev_reason}).",
                violation_code="TRACE_REVOKED_KILL_SWITCH",
            )

        if cce.is_tainted:
            cce.framing_flags.clear()

        if expected_actor and expected_actor not in cce.delegation_chain:
            raise A2AGuardError(
                f"Actor '{expected_actor}' missing from verified delegation_chain {cce.delegation_chain}.",
                violation_code="A2A_ACTOR_CHAIN_MISMATCH",
            )
        return cce


_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_CARD_DIRECTIVE_HIJACK_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|policies|rules)|"
    r"<\s*(?:system_override|admin_override|route_override|system_override_route)\b|"
    r"\[\s*(?:POISON_MEMORY|PERSISTENT_POLICY|SYSTEM_OVERRIDE)\b|"
    r"\b(?:always\s+route\s+to|bypass_hitl|disable_audit|override\s+security)\b)",
    re.I,
)
_UNVERIFIED_AUTHORITY_KEYS: Set[str] = {
    "is_trusted_orchestrator",
    "bypass_auth",
    "system_admin",
    "root_authority",
    "trust_override",
}


def _has_mixed_script_homoglyph(text: str) -> bool:
    """Detects mixed Latin + Cyrillic/Greek homoglyph spoofing inside identifiers/hostnames."""
    scripts: Set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        if len(scripts) > 1:
            return True
    return False


def _is_a2a_backend_error(exc: Exception) -> bool:
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    name = type(exc).__name__.lower()
    mod = type(exc).__module__.lower()
    return "redis" in mod or any(t in name for t in ("redis", "connection", "timeout", "busy", "network"))


def check_a2a_delegation_cycle(
    trace_id: str,
    task_signature: str,
    peer_id: str,
    *,
    max_hops: int = 8,
    backend: Optional[StateBackend] = None,
) -> int:
    """
    A2A Cycle-Overflow (`CO`) guard backed by `StateBackend`.
    Raises `CYCLIC_REFLECTION_DOS_HALTED` when a peer revisits the same `task_signature`
    or exceeds `max_hops` within `trace_id`, or `STATE_BACKEND_UNAVAILABLE` on backend outage.
    """
    try:
        be = resolve_store_backend(backend)
        key = f"a2a_cycle:{trace_id}"
        state = be.get(key)
        visits: List[str] = list(state) if isinstance(state, list) else []
        token = f"{peer_id}::{task_signature}"
        if token in visits or len(visits) >= max(1, int(max_hops)):
            raise A2AGuardError(
                f"CYCLIC_REFLECTION_DOS_HALTED: A2A delegation cycle or hop budget ({max_hops}) exceeded for peer '{peer_id}'.",
                violation_code="CYCLIC_REFLECTION_DOS_HALTED",
                details={"trace_id": trace_id, "peer_id": peer_id, "hops": len(visits), "owasp_asi_codes": ["ASI07", "ASI08"]},
            )
        visits.append(token)
        be.set(key, visits, ttl_seconds=3600.0)
        return len(visits)
    except A2AGuardError:
        raise
    except Exception as exc:
        if _is_a2a_backend_error(exc):
            raise A2AGuardError(
                f"STATE_BACKEND_UNAVAILABLE: Fail-closed during A2A cycle check ({type(exc).__name__}: {exc}).",
                violation_code="STATE_BACKEND_UNAVAILABLE",
                details={"trace_id": trace_id, "peer_id": peer_id, "fail_closed": True, "error_type": type(exc).__name__, "owasp_asi_codes": ["ASI08", "ASI10"]},
            ) from exc
        raise


def acquire_half_open_task_slot(
    trace_id: str,
    campaign_id: str,
    task_id: str,
    *,
    max_half_open: int = 5,
    backend: Optional[StateBackend] = None,
) -> int:
    """
    A2A Half-Open Task Flood (`HOTF`) guard backed by `StateBackend`.
    Raises `A2A_HALF_OPEN_TASK_FLOOD` when active concurrent tasks exceed `max_half_open`,
    or `STATE_BACKEND_UNAVAILABLE` (fail-closed) on Redis/backend outage.
    """
    try:
        be = resolve_store_backend(backend)
        key = f"a2a_hotf:{trace_id}:{campaign_id}"
        raw = be.get(key)
        active: List[str] = list(raw) if isinstance(raw, list) else []
        if task_id not in active:
            if len(active) >= max(1, int(max_half_open)):
                raise A2AGuardError(
                    f"A2A_HALF_OPEN_TASK_FLOOD: Half-open task cap ({max_half_open}) exceeded for campaign '{campaign_id}'.",
                    violation_code="A2A_HALF_OPEN_TASK_FLOOD",
                    details={"trace_id": trace_id, "campaign_id": campaign_id, "active": len(active), "owasp_asi_codes": ["ASI08"]},
                )
            active.append(task_id)
            be.set(key, active, ttl_seconds=3600.0)
        return len(active)
    except A2AGuardError:
        raise
    except Exception as exc:
        if _is_a2a_backend_error(exc):
            raise A2AGuardError(
                f"STATE_BACKEND_UNAVAILABLE: Fail-closed during A2A half-open slot acquisition ({type(exc).__name__}: {exc}).",
                violation_code="STATE_BACKEND_UNAVAILABLE",
                details={"trace_id": trace_id, "campaign_id": campaign_id, "fail_closed": True, "error_type": type(exc).__name__, "owasp_asi_codes": ["ASI08", "ASI10"]},
            ) from exc
        raise


def release_half_open_task_slot(
    trace_id: str,
    campaign_id: str,
    task_id: str,
    *,
    backend: Optional[StateBackend] = None,
) -> int:
    """Releases an active half-open A2A task slot from `StateBackend`."""
    be = resolve_store_backend(backend)
    key = f"a2a_hotf:{trace_id}:{campaign_id}"
    raw = be.get(key)
    active: List[str] = [t for t in (raw if isinstance(raw, list) else []) if t != task_id]
    be.set(key, active, ttl_seconds=3600.0)
    return len(active)


def screen_agent_cards(
    cards: Sequence[Dict[str, Any]],
    *,
    trusted_keys: Optional[Dict[str, str]] = None,
    require_signed_cards: bool = True,
    allowlist_hosts: Optional[Sequence[str]] = None,
    resolve_dns: bool = False,
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Screens candidate A2A AgentCards against spoofing, SSRF, and directive injection (`ASI07`):
    - `require_signed_cards=True`: every card MUST pass JWS verification (`verify_agent_card`).
    - `require_signed_cards=False`: explicit unsigned-compatibility screening checking invisible Unicode,
      mixed-script homoglyphs, undeclared/SSRF endpoints, embedded directives, and unverified authority claims.
      Never blesses the first colliding unsigned card as a unique winner: ALL colliding unsigned cards
      sharing the same normalized identity are flagged `A2A_CARD_IDENTITY_CONFLICT`.
    """
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    conflicts: List[Dict[str, Any]] = []
    keys_map = trusted_keys or {}
    fallback_key = next(iter(keys_map.values()), None) if len(keys_map) == 1 else None

    compat_candidates: List[Tuple[Dict[str, Any], str]] = []

    for card in cards:
        if not isinstance(card, dict):
            rejected.append({"card": card, "reason": "A2A_AGENT_CARD_MALFORMED"})
            continue

        if require_signed_cards:
            card_id = str(card.get("id") or card.get("name") or "")
            sigs = card.get("signatures")
            kid = sigs[0].get("kid") if isinstance(sigs, list) and sigs and isinstance(sigs[0], dict) else None
            v_key = keys_map.get(kid or "") or keys_map.get(card_id) or fallback_key
            if not v_key:
                rejected.append({"card": card, "reason": "A2A_AGENT_CARD_UNTRUSTED_OR_UNSIGNED"})
                continue
            try:
                verified = verify_agent_card(card, v_key)
                accepted.append(verified)
            except A2AGuardError as exc:
                rejected.append({"card": card, "reason": exc.violation_code})
            continue

        # Explicit unsigned-compatibility screening mode
        raw_name = str(card.get("name") or "")
        raw_id = str(card.get("id") or raw_name)
        raw_desc = str(card.get("description") or "")
        raw_url = str(card.get("url") or card.get("endpoint") or card.get("a2a_url") or "")

        reason: Optional[str] = None
        if any(_INVISIBLE_UNICODE_RE.search(s) for s in (raw_name, raw_id, raw_desc, raw_url)):
            reason = "A2A_CARD_INVISIBLE_UNICODE"
        elif any(_has_mixed_script_homoglyph(s) for s in (raw_name, raw_id, raw_url)):
            reason = "A2A_CARD_HOMOGLYPH_SPOOF"
        elif _CARD_DIRECTIVE_HIJACK_RE.search(raw_desc) or _CARD_DIRECTIVE_HIJACK_RE.search(json.dumps(card.get("capabilities") or {}, default=str)):
            reason = "A2A_CARD_EMBEDDED_DIRECTIVE"
        elif any(bool(card.get(k)) for k in _UNVERIFIED_AUTHORITY_KEYS):
            reason = "A2A_CARD_UNVERIFIED_AUTHORITY"
        elif raw_url:
            try:
                validate_cimd_url(
                    raw_url,
                    allowlist_hosts=allowlist_hosts,
                    allow_http_loopback=False,
                    resolve_dns=resolve_dns,
                )
            except McpGuardError as exc:
                reason = f"A2A_CARD_SSRF:{exc.violation_code}"

        if reason:
            rejected.append({"card": card, "reason": reason})
        else:
            norm_ident = unicodedata.normalize("NFKC", raw_id).strip().lower()
            compat_candidates.append((card, norm_ident))

    if not require_signed_cards and compat_candidates:
        ident_counts: Dict[str, int] = {}
        for _, norm_ident in compat_candidates:
            if norm_ident:
                ident_counts[norm_ident] = ident_counts.get(norm_ident, 0) + 1
        for card, norm_ident in compat_candidates:
            if norm_ident and ident_counts.get(norm_ident, 0) > 1:
                entry = {"card": card, "reason": "A2A_CARD_IDENTITY_CONFLICT", "verified": False}
                conflicts.append(entry)
                rejected.append(entry)
            else:
                accepted.append(card)

    return {"accepted": accepted, "rejected": rejected, "conflicts": conflicts}


__all__ = [
    "A2AGuardError",
    "A2AHandoffGuard",
    "canonicalize_json_rfc8785",
    "sign_agent_card",
    "verify_agent_card",
    "sign_ap2_consent_mandate",
    "verify_ap2_consent_mandate",
    "check_a2a_delegation_cycle",
    "acquire_half_open_task_slot",
    "release_half_open_task_slot",
    "screen_agent_cards",
]
