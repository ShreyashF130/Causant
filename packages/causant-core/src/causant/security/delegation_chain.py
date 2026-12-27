"""
IETF WIMSE (`draft-asor-wimse-agent-delegation-chain`) + RFC 8693 Chained
Cryptographic Scope Attenuation for Multi-Agent Delegation (OWASP ASI03).

Provides:
- `DelegationHopToken`: immutable signed hop carrying `parent_hash`, `sub`, `act`,
  `scopes`, `aud`, `trace_id`, `iat`, `exp`, `max_depth`, and HMAC-SHA256 signature.
- `DelegationChainBroker`: `issue_root_token`, `attenuate_for_handoff`, and
  `verify_delegation_chain` (walking the FULL chain root -> leaf, enforcing
  strict monotonic scope subsumption, bounded expiry, hash-link integrity,
  and cross-pod revocation via `StateBackend`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from causant.state.backend import (
    TRACE_REVOKED_KILL_SWITCH,
    StateBackend,
    is_trace_revoked,
)


def _is_backend_error(exc: Exception) -> bool:
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    name = type(exc).__name__.lower()
    mod = type(exc).__module__.lower()
    return "redis" in mod or any(t in name for t in ("redis", "connection", "timeout", "busy", "network"))


class DelegationChainError(PermissionError):
    """Raised on delegation chain tampering, scope escalation, expiry, or revocation."""

    def __init__(self, message: str, violation_code: str = "DELEGATION_CHAIN_TAMPERED", details: Optional[dict] = None):
        super().__init__(message)
        self.message = message
        self.violation_code = violation_code
        self.details = details or {}
        try:
            from causant.server.event_client import emit_control_plane_event
            emit_control_plane_event({
                "agent_id": "delegation_broker",
                "tool_name": "delegation_chain",
                "category": "DELEGATION",
                "disposition": "DENY",
                "violation_code": violation_code,
                "asi_codes": ["ASI03"],
                "reason": message,
            })
        except Exception:
            pass


@dataclass(frozen=True)
class DelegationHopToken:
    """Single hop token in a WIMSE chained agent delegation chain."""

    sub: str
    act: Tuple[str, ...]
    scopes: FrozenSet[str]
    aud: str
    trace_id: str
    iat: float
    exp: float
    max_depth: int = 4
    parent_hash: Optional[str] = None
    signature: str = ""

    @property
    def depth(self) -> int:
        return len(self.act)

    def canonical_payload(self) -> str:
        body = {
            "sub": self.sub,
            "act": list(self.act),
            "scopes": sorted(self.scopes),
            "aud": self.aud,
            "trace_id": self.trace_id,
            "iat": round(float(self.iat), 6),
            "exp": round(float(self.exp), 6),
            "max_depth": int(self.max_depth),
            "parent_hash": self.parent_hash,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def token_hash(self) -> str:
        full = f"{self.canonical_payload()}|{self.signature}"
        return hashlib.sha256(full.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return {
            "sub": self.sub,
            "act": list(self.act),
            "scopes": sorted(self.scopes),
            "aud": self.aud,
            "trace_id": self.trace_id,
            "iat": self.iat,
            "exp": self.exp,
            "max_depth": self.max_depth,
            "parent_hash": self.parent_hash,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, raw: dict) -> DelegationHopToken:
        return cls(
            sub=str(raw.get("sub") or ""),
            act=tuple(str(x) for x in (raw.get("act") or ())),
            scopes=frozenset(str(s) for s in (raw.get("scopes") or ())),
            aud=str(raw.get("aud") or ""),
            trace_id=str(raw.get("trace_id") or ""),
            iat=float(raw.get("iat") or 0.0),
            exp=float(raw.get("exp") or 0.0),
            max_depth=int(raw.get("max_depth", 4)),
            parent_hash=raw.get("parent_hash"),
            signature=str(raw.get("signature") or ""),
        )


@dataclass
class VerifiedDelegationResult:
    valid: bool
    sub: str
    act: Tuple[str, ...]
    effective_scopes: FrozenSet[str]
    trace_id: str
    depth: int
    aud: str


class DelegationChainBroker:
    """Mints, monotonically attenuates, and verifies full WIMSE delegation chains."""

    def __init__(self, secret_key: Optional[str] = None):
        raw_secret = secret_key or os.getenv("CAUSANT_DELEGATION_SECRET") or os.getenv("CAUSANT_HITL_SECRET") or "causant-dev-delegation-secret"
        self._secret = raw_secret.encode("utf-8")

    def _sign(self, canonical_payload: str) -> str:
        return hmac.new(self._secret, canonical_payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _verify_sig(self, token: DelegationHopToken) -> bool:
        expected = self._sign(token.canonical_payload())
        return hmac.compare_digest(expected, str(token.signature or ""))

    def issue_root_token(
        self,
        *,
        sub: str,
        root_agent: str,
        scopes: Iterable[str],
        aud: str,
        trace_id: str,
        ttl_seconds: float = 300.0,
        max_depth: int = 4,
    ) -> DelegationHopToken:
        now = time.time()
        norm_scopes = frozenset(str(s).strip().lower() for s in scopes if str(s).strip())
        unsigned = DelegationHopToken(
            sub=str(sub),
            act=(str(root_agent),),
            scopes=norm_scopes,
            aud=str(aud),
            trace_id=str(trace_id),
            iat=now,
            exp=now + max(1.0, float(ttl_seconds)),
            max_depth=max(1, int(max_depth)),
            parent_hash=None,
            signature="",
        )
        sig = self._sign(unsigned.canonical_payload())
        return DelegationHopToken(
            sub=unsigned.sub,
            act=unsigned.act,
            scopes=unsigned.scopes,
            aud=unsigned.aud,
            trace_id=unsigned.trace_id,
            iat=unsigned.iat,
            exp=unsigned.exp,
            max_depth=unsigned.max_depth,
            parent_hash=None,
            signature=sig,
        )

    def attenuate_for_handoff(
        self,
        parent_token: DelegationHopToken,
        *,
        child_agent: str,
        child_scopes: Iterable[str],
        ttl_seconds: Optional[float] = None,
        aud: Optional[str] = None,
    ) -> DelegationHopToken:
        now = time.time()
        if not self._verify_sig(parent_token):
            raise DelegationChainError(
                "DELEGATION_CHAIN_TAMPERED: Parent hop token signature is invalid.",
                violation_code="DELEGATION_CHAIN_TAMPERED",
                details={"owasp_asi_codes": ["ASI03"]},
            )
        if parent_token.exp <= now:
            raise DelegationChainError(
                "DELEGATION_CHAIN_EXPIRED: Parent hop token has expired.",
                violation_code="DELEGATION_CHAIN_TAMPERED",
                details={"reason": "parent_expired", "owasp_asi_codes": ["ASI03"]},
            )
        norm_child_scopes = frozenset(str(s).strip().lower() for s in child_scopes if str(s).strip())
        # Strict monotonic scope subsumption: child_scopes MUST be a subset of parent_scopes
        if not norm_child_scopes.issubset(parent_token.scopes):
            widened = sorted(norm_child_scopes - parent_token.scopes)
            raise DelegationChainError(
                f"DELEGATION_SCOPE_ESCALATION_BLOCKED: Child agent '{child_agent}' attempted to widen scopes {widened}.",
                violation_code="DELEGATION_SCOPE_ESCALATION_BLOCKED",
                details={"widened_scopes": widened, "parent_scopes": sorted(parent_token.scopes), "owasp_asi_codes": ["ASI03"]},
            )
        new_act = parent_token.act + (str(child_agent),)
        if len(new_act) > parent_token.max_depth:
            raise DelegationChainError(
                f"DELEGATION_CHAIN_DEPTH_EXCEEDED: Depth {len(new_act)} exceeds max_depth={parent_token.max_depth}.",
                violation_code="DELEGATION_SCOPE_ESCALATION_BLOCKED",
                details={"depth": len(new_act), "max_depth": parent_token.max_depth, "owasp_asi_codes": ["ASI03"]},
            )
        # Bounded expiry: exp_child MUST be <= exp_parent
        if ttl_seconds is None:
            child_exp = parent_token.exp
        else:
            candidate_exp = now + float(ttl_seconds)
            if candidate_exp > parent_token.exp + 1e-6:
                raise DelegationChainError(
                    "DELEGATION_EXPIRY_WIDENING_BLOCKED: Child token expiry exceeds parent token expiry.",
                    violation_code="DELEGATION_SCOPE_ESCALATION_BLOCKED",
                    details={"child_exp": candidate_exp, "parent_exp": parent_token.exp, "owasp_asi_codes": ["ASI03"]},
                )
            child_exp = min(candidate_exp, parent_token.exp)

        unsigned = DelegationHopToken(
            sub=parent_token.sub,
            act=new_act,
            scopes=norm_child_scopes,
            aud=str(aud if aud is not None else parent_token.aud),
            trace_id=parent_token.trace_id,
            iat=now,
            exp=child_exp,
            max_depth=parent_token.max_depth,
            parent_hash=parent_token.token_hash(),
            signature="",
        )
        sig = self._sign(unsigned.canonical_payload())
        return DelegationHopToken(
            sub=unsigned.sub,
            act=unsigned.act,
            scopes=unsigned.scopes,
            aud=unsigned.aud,
            trace_id=unsigned.trace_id,
            iat=unsigned.iat,
            exp=unsigned.exp,
            max_depth=unsigned.max_depth,
            parent_hash=unsigned.parent_hash,
            signature=sig,
        )

    def verify_delegation_chain(
        self,
        chain: Sequence[Any],
        *,
        required_scope: Optional[str] = None,
        expected_aud: Optional[str] = None,
        backend: Optional[StateBackend] = None,
        check_revocation: bool = True,
    ) -> VerifiedDelegationResult:
        """
        Walks the FULL delegation chain root -> leaf, verifying every signature,
        every `parent_hash` link, monotonic scope narrowing, bounded expiry,
        and revocation via `StateBackend`. Returns AND-Gate effective scopes.
        """
        if not chain:
            raise DelegationChainError(
                "DELEGATION_CHAIN_TAMPERED: Empty delegation chain.",
                violation_code="DELEGATION_CHAIN_TAMPERED",
                details={"owasp_asi_codes": ["ASI03"]},
            )
        tokens: List[DelegationHopToken] = [
            t if isinstance(t, DelegationHopToken) else DelegationHopToken.from_dict(t)
            for t in chain
        ]
        now = time.time()
        root = tokens[0]
        if root.parent_hash is not None:
            raise DelegationChainError(
                "DELEGATION_CHAIN_TAMPERED: Root token must not carry parent_hash.",
                violation_code="DELEGATION_CHAIN_TAMPERED",
                details={"owasp_asi_codes": ["ASI03"]},
            )

        effective_scopes: FrozenSet[str] = root.scopes
        prev: Optional[DelegationHopToken] = None

        for idx, tok in enumerate(tokens):
            if not self._verify_sig(tok):
                raise DelegationChainError(
                    f"DELEGATION_CHAIN_TAMPERED: Invalid HMAC signature at hop {idx}.",
                    violation_code="DELEGATION_CHAIN_TAMPERED",
                    details={"hop": idx, "owasp_asi_codes": ["ASI03"]},
                )
            if tok.exp <= now:
                raise DelegationChainError(
                    f"DELEGATION_CHAIN_EXPIRED: Hop {idx} token has expired.",
                    violation_code="DELEGATION_CHAIN_TAMPERED",
                    details={"hop": idx, "reason": "expired", "owasp_asi_codes": ["ASI03"]},
                )
            if idx > 0 and prev is not None:
                if tok.parent_hash != prev.token_hash():
                    raise DelegationChainError(
                        f"DELEGATION_CHAIN_TAMPERED: Broken parent_hash link at hop {idx}.",
                        violation_code="DELEGATION_CHAIN_TAMPERED",
                        details={"hop": idx, "owasp_asi_codes": ["ASI03"]},
                    )
                if tok.sub != root.sub or tok.trace_id != root.trace_id:
                    raise DelegationChainError(
                        f"DELEGATION_CHAIN_TAMPERED: Subject or trace_id mismatch at hop {idx}.",
                        violation_code="DELEGATION_CHAIN_TAMPERED",
                        details={"hop": idx, "owasp_asi_codes": ["ASI03"]},
                    )
                if not tok.scopes.issubset(prev.scopes):
                    raise DelegationChainError(
                        f"DELEGATION_SCOPE_ESCALATION_BLOCKED: Scope widening detected at hop {idx}.",
                        violation_code="DELEGATION_SCOPE_ESCALATION_BLOCKED",
                        details={"hop": idx, "widened": sorted(tok.scopes - prev.scopes), "owasp_asi_codes": ["ASI03"]},
                    )
                if tok.exp > prev.exp + 1e-6:
                    raise DelegationChainError(
                        f"DELEGATION_EXPIRY_WIDENING_BLOCKED: Hop {idx} expiry exceeds parent expiry.",
                        violation_code="DELEGATION_SCOPE_ESCALATION_BLOCKED",
                        details={"hop": idx, "owasp_asi_codes": ["ASI03"]},
                    )
                if len(tok.act) > root.max_depth:
                    raise DelegationChainError(
                        f"DELEGATION_CHAIN_DEPTH_EXCEEDED: Hop {idx} depth exceeds max_depth={root.max_depth}.",
                        violation_code="DELEGATION_SCOPE_ESCALATION_BLOCKED",
                        details={"hop": idx, "max_depth": root.max_depth, "owasp_asi_codes": ["ASI03"]},
                    )
            effective_scopes = effective_scopes & tok.scopes
            prev = tok

        leaf = tokens[-1]
        if expected_aud and leaf.aud != expected_aud:
            raise DelegationChainError(
                f"DELEGATION_AUDIENCE_MISMATCH: Token audience '{leaf.aud}' != '{expected_aud}'.",
                violation_code="DELEGATION_CHAIN_TAMPERED",
                details={"expected_aud": expected_aud, "token_aud": leaf.aud, "owasp_asi_codes": ["ASI03"]},
            )

        if check_revocation and leaf.trace_id:
            try:
                revoked, rev_reason = is_trace_revoked(leaf.trace_id, backend=backend)
            except Exception as exc:
                if _is_backend_error(exc):
                    raise DelegationChainError(
                        f"STATE_BACKEND_UNAVAILABLE: Fail-closed during delegation revocation check ({type(exc).__name__}: {exc}).",
                        violation_code="STATE_BACKEND_UNAVAILABLE",
                        details={"fail_closed": True, "trace_id": leaf.trace_id},
                    ) from exc
                raise
            if revoked:
                raise DelegationChainError(
                    f"TRACE_REVOKED_KILL_SWITCH: Delegation chain revoked ({rev_reason}).",
                    violation_code=TRACE_REVOKED_KILL_SWITCH,
                    details={"trace_id": leaf.trace_id, "reason": rev_reason, "owasp_asi_codes": ["ASI03", "ASI10"]},
                )

        if required_scope:
            req_norm = str(required_scope).strip().lower()
            if req_norm not in effective_scopes and "*" not in effective_scopes:
                raise DelegationChainError(
                    f"DELEGATION_SCOPE_ESCALATION_BLOCKED: Scope '{req_norm}' not in effective scopes {sorted(effective_scopes)}.",
                    violation_code="DELEGATION_SCOPE_ESCALATION_BLOCKED",
                    details={"required_scope": req_norm, "effective_scopes": sorted(effective_scopes), "owasp_asi_codes": ["ASI03"]},
                )

        return VerifiedDelegationResult(
            valid=True,
            sub=leaf.sub,
            act=leaf.act,
            effective_scopes=effective_scopes,
            trace_id=leaf.trace_id,
            depth=len(leaf.act),
            aud=leaf.aud,
        )


__all__ = [
    "DelegationChainError",
    "DelegationHopToken",
    "VerifiedDelegationResult",
    "DelegationChainBroker",
]
