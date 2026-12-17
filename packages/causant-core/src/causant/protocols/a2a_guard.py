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
import time
import uuid
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import jwt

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


__all__ = [
    "A2AGuardError",
    "A2AHandoffGuard",
    "canonicalize_json_rfc8785",
    "sign_agent_card",
    "verify_agent_card",
    "sign_ap2_consent_mandate",
    "verify_ap2_consent_mandate",
]
