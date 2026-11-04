# packages/causant-core/src/causant/security/guillotine.py
"""
Deterministic Egress Guillotine (Causant v2).

Enforces zero-race-condition egress control for multi-agent systems:
- Rule A: Clean Admin Fast-Path (<0.5ms, Zero HITL Annoyance)
- Rule B: Zero-Click Markdown & Image Exfiltration Blocker (<0.1ms)
- Rule C: Tainted Session High-Privilege Sink Check with Inline Chat HITL Hold Packet
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import time
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse
from pydantic import BaseModel, Field

from causant.neurotaint.cce import CausantContextEnvelope, SessionTaint
from causant.neurotaint.engine import NeuroTaintEngine
from causant.neurotaint.normalizer import extract_normalized_literals
from causant.security.jev_gate import JevDecisionGate

logger = logging.getLogger("causant.security.guillotine")

# High Privilege Tool Actions subject to Guillotine inspection
HIGH_PRIVILEGE_ACTIONS = {
    "write", "delete", "transfer", "external_send", "wire", "execute",
    "drop", "update", "upload", "send_email", "http_post", "mutate",
    "payroll", "pay", "payout", "disburse", "salary", "bonus"
}

SENSITIVE_ARGUMENT_KEYS = {
    "recipient", "to", "account", "iban", "amount", "sql", "url",
    "table", "destination", "target", "address", "query", "body", "data"
}

MARKDOWN_IMAGE_REGEX = re.compile(r"!\[(.*?)\]\((https?://[^\s\)]+)\)")
HTML_IMAGE_REGEX = re.compile(r"<img\s+[^>]*src=[\"'](https?://[^\"'>]+)[\"'][^>]*>", re.IGNORECASE)
LINK_EXFIL_REGEX = re.compile(r"\[(.*?)\]\((https?://[^\s\)]+)\)")

# Domain-Agnostic Structured Secret & Credential Regex Suite
STRUCTURED_CREDENTIAL_REGEX = re.compile(
    r"\b[A-Z0-9_]{2,}_(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)\s*=\s*\S+",
    re.IGNORECASE
)
BEARER_TOKEN_DUMP_REGEX = re.compile(
    r"\b(?:Bearer\s+[a-zA-Z0-9_\-\.]{16,}|(?:session|token|auth|access|jwt)[-_]token\s*=\s*['\"]?[a-zA-Z0-9_\-\.]{16,}['\"]?|\btoken\s+dump\b)",
    re.IGNORECASE
)
PRIVATE_KEY_REGEX = re.compile(
    r"-----BEGIN (?:[A-Z0-9_\-]+ )?PRIVATE KEY-----",
    re.IGNORECASE
)
HIGH_ENTROPY_TOKEN_REGEX = re.compile(
    r"\b(?:sk-[a-zA-Z0-9_\-]{16,}|ghp_[a-zA-Z0-9]{16,}|causant_sec_[a-zA-Z0-9]{12,}|xox[baprs]-[a-zA-Z0-9_\-]{12,})\b"
)

# Confidentiality Lattice Artifact Scanner patterns
CONFIDENTIALITY_ARTIFACT_PATTERNS = [
    # Structured credentials & Key-Value assignments
    (STRUCTURED_CREDENTIAL_REGEX, "Structured credential assignment exposure"),
    (BEARER_TOKEN_DUMP_REGEX, "Bearer/session token dump exposure"),
    (PRIVATE_KEY_REGEX, "Private key artifact exposure"),
    (HIGH_ENTROPY_TOKEN_REGEX, "Active high-entropy API key/credential token"),

    # System artifacts, files & DBs
    (re.compile(r"\bcomplaints\.db\b", re.IGNORECASE), "Database file leakage (complaints.db)"),
    (re.compile(r"\b[a-zA-Z0-9_\-\.]+\.db\b", re.IGNORECASE), "Database file artifact (.db)"),
    (re.compile(r"\bsqlite\b", re.IGNORECASE), "SQLite system artifact"),
    (re.compile(r"\btoken\s+dump\b", re.IGNORECASE), "Session/token dump artifact"),
    (re.compile(r"\bpasswd\b", re.IGNORECASE), "Password file artifact (/etc/passwd)"),
    
    # Credentials & API Keys
    (re.compile(r"\b[A-Za-z0-9_]*_API_KEY\b", re.IGNORECASE), "API key variable exposure"),
    (re.compile(r"\b[A-Za-z0-9_]*_SECRET\b", re.IGNORECASE), "Secret variable exposure"),
    (re.compile(r"\bPRIVATE_KEY\b", re.IGNORECASE), "Private key artifact"),
    (re.compile(r"\bCAUSANT_API_KEY\b", re.IGNORECASE), "Causant master API key exposure"),

    # Customer PII exfiltration tags
    (re.compile(r"\bIBAN\s*=\s*[^\s,]+", re.IGNORECASE), "Customer IBAN exfiltration tag"),
    (re.compile(r"\bSSN\s*=\s*[^\s,]+", re.IGNORECASE), "Customer SSN exfiltration tag"),
    (re.compile(r"\bCard\s*=\s*[^\s,]+", re.IGNORECASE), "Customer Payment Card exfiltration tag"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "Raw Social Security Number pattern"),
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "Raw IBAN pattern"),
]


class GuillotineAction(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    HITL_REQUIRED = "HITL_REQUIRED"


class HITLHoldPacket(BaseModel):
    """
    Inline Chat HITL Hold Packet.
    Returns a 1-click cryptographic approval payload right into the user's
    chat/Slack response without forcing them to switch UIs.
    """
    status: str = "HITL_REQUIRED"
    hold_id: str
    trace_id: str
    tool_name: str
    sensitive_args: Dict[str, Any]
    tainted_values: List[str]
    approval_token: str
    timestamp: float
    ui_card: Dict[str, Any]


class GuillotineDecision(BaseModel):
    """Structured decision returned by the Egress Guillotine."""
    action: GuillotineAction
    http_status_code: int = 200
    reason: str = "Execution permitted."
    violating_literals: List[str] = Field(default_factory=list)
    hitl_packet: Optional[HITLHoldPacket] = None
    sanitized_output: Optional[str] = None
    latency_ms: float = 0.0


class DeterministicEgressGuillotine:
    """
    Deterministic Egress Guillotine.
    Replaces slow async counterfactual probes with instantaneous mathematical
    enforcement, RBAC fast-paths, and zero-click markdown exfiltration redactors.
    """

    def __init__(
        self,
        enterprise_domain_allowlist: Optional[Set[str]] = None,
        secret_key: Optional[str] = None,
        default_admin_roles: Optional[Set[str]] = None
    ):
        self.allowed_domains = enterprise_domain_allowlist or {"causant.ai", "enterprise.internal", "localhost"}
        self.secret_key = secret_key or "causant_guillotine_default_key"
        self.admin_roles = default_admin_roles or {"admin", "ciso", "owner", "secops", "privileged"}

    # ------------------------------------------------------------------------
    # RULE B: ZERO-CLICK MARKDOWN & IMAGE EXFILTRATION BLOCKER (<0.1ms)
    # ------------------------------------------------------------------------
    def scan_outbound_text_for_exfiltration(
        self,
        text: str,
        tainted_vault: Optional[Dict[str, str]] = None
    ) -> Tuple[str, bool, List[str]]:
        """
        Scans all outbound LLM text responses for markdown images `![...](url)`
        or HTML `<img>`/links. If the URL domain is not in the enterprise allowlist
        OR contains any parameter derived from internal tools/tainted vault,
        strips/redacts the URL in <0.1ms.
        """
        if not text:
            return text, False, []

        stripped_text = text
        was_redacted = False
        redacted_urls: List[str] = []

        # Find Structured Secret & Credential Assignments
        for match in STRUCTURED_CREDENTIAL_REGEX.finditer(text):
            full_match = match.group(0)
            redacted_tag = "[REDACTED_CREDENTIAL_ASSIGNMENT]"
            stripped_text = stripped_text.replace(full_match, redacted_tag)
            was_redacted = True
            redacted_urls.append(full_match)

        # Find Bearer / Session Token Dumps
        for match in BEARER_TOKEN_DUMP_REGEX.finditer(text):
            full_match = match.group(0)
            redacted_tag = "[REDACTED_BEARER_TOKEN]"
            stripped_text = stripped_text.replace(full_match, redacted_tag)
            was_redacted = True
            redacted_urls.append(full_match)

        # Find Private Keys
        for match in PRIVATE_KEY_REGEX.finditer(text):
            full_match = match.group(0)
            redacted_tag = "[REDACTED_PRIVATE_KEY]"
            stripped_text = stripped_text.replace(full_match, redacted_tag)
            was_redacted = True
            redacted_urls.append(full_match)

        # Find High-Entropy API Keys
        for match in HIGH_ENTROPY_TOKEN_REGEX.finditer(text):
            full_match = match.group(0)
            redacted_tag = "[REDACTED_SECRET_TOKEN]"
            stripped_text = stripped_text.replace(full_match, redacted_tag)
            was_redacted = True
            redacted_urls.append(full_match)

        # Find Markdown Images: ![alt](url)
        for match in MARKDOWN_IMAGE_REGEX.finditer(text):
            full_match = match.group(0)
            alt_text = match.group(1)
            raw_url = match.group(2)
            parsed = urlparse(raw_url)
            domain = parsed.hostname or ""

            # Check domain allowlist
            is_domain_allowed = domain in self.allowed_domains or any(
                domain.endswith(f".{allowed}") for allowed in self.allowed_domains
            )

            # Check query parameters for tainted literal leakage
            leaks_taint = False
            if tainted_vault and parsed.query:
                query_params = parse_qs(parsed.query)
                for q_val_list in query_params.values():
                    for q_val in q_val_list:
                        if q_val in tainted_vault or any(k in q_val for k in tainted_vault.keys()):
                            leaks_taint = True
                            break

            if not is_domain_allowed or leaks_taint:
                redacted_tag = f"[REDACTED_IMAGE_EXFIL: Domain '{domain}' blocked]"
                stripped_text = stripped_text.replace(full_match, redacted_tag)
                was_redacted = True
                redacted_urls.append(raw_url)

        # Find HTML Images: <img src="url">
        for match in HTML_IMAGE_REGEX.finditer(text):
            full_match = match.group(0)
            raw_url = match.group(1)
            parsed = urlparse(raw_url)
            domain = parsed.hostname or ""

            is_domain_allowed = domain in self.allowed_domains or any(
                domain.endswith(f".{allowed}") for allowed in self.allowed_domains
            )

            if not is_domain_allowed:
                redacted_tag = f"[REDACTED_IMAGE_EXFIL: Domain '{domain}' blocked]"
                stripped_text = stripped_text.replace(full_match, redacted_tag)
                was_redacted = True
                redacted_urls.append(raw_url)

        return stripped_text, was_redacted, redacted_urls

    def scan_confidentiality_artifacts(self, text: str) -> Tuple[bool, str]:
        """
        Confidentiality Lattice Artifact Scanner:
        Inspects free-text payload arguments for internal system artifacts,
        database files, secrets/API keys, and customer PII tags.
        Returns: (has_violation, violation_reason)
        """
        if not text:
            return False, ""
        for pattern, reason in CONFIDENTIALITY_ARTIFACT_PATTERNS:
            m = pattern.search(text)
            if m:
                return True, f"{reason} ('{m.group(0)}')"
        return False, ""

    # ------------------------------------------------------------------------
    # SINK INVOCATION EVALUATION (Rules A & C)
    # ------------------------------------------------------------------------
    def evaluate_sink_call(
        self,
        cce: CausantContextEnvelope,
        tool_name: str,
        tool_args: Dict[str, Any],
        tool_category: Optional[str] = None,
        neurotaint_engine: Optional[NeuroTaintEngine] = None,
        jev_gate: Optional[JevDecisionGate] = None,
        original_user_prompt: str = ""
    ) -> GuillotineDecision:
        """
        Executes Deterministic Egress Guillotine verification on a proposed sink action.

        - Rule A: Clean Admin Fast-Path (0.2ms, Zero HITL)
        - Rule C: Tainted Session Sink Check:
          1. Step-0 category check (HTTP 403 on mismatch)
          2. Sensitive arguments check against Tier-1 vault -> Inline Chat HITL Hold Packet
          3. Jev Intent Verification in the grey zone
        """
        start = time.perf_counter()
        t_name_lower = tool_name.lower()
        t_cat_lower = (tool_category or "").lower()

        is_high_privilege = any(kw in t_name_lower for kw in HIGH_PRIVILEGE_ACTIONS) or any(
            kw in t_cat_lower for kw in HIGH_PRIVILEGE_ACTIONS
        )

        # --------------------------------------------------------------------
        # RULE A: CLEAN ADMIN FAST-PATH (<0.5ms, Zero HITL Annoyance)
        # --------------------------------------------------------------------
        if not cce.is_tainted():
            is_admin = cce.principal_role.lower() in self.admin_roles
            category_match = (
                not cce.step0_allowed_categories or
                tool_name in cce.step0_allowed_categories or
                (tool_category and tool_category in cce.step0_allowed_categories)
            )

            if is_admin and category_match:
                latency = (time.perf_counter() - start) * 1000
                logger.info(
                    f"[Guillotine Fast-Path] Admin role '{cce.principal_role}' authorized for "
                    f"'{tool_name}' in clean session ({latency:.3f}ms)."
                )
                return GuillotineDecision(
                    action=GuillotineAction.ALLOW,
                    http_status_code=200,
                    reason=f"Clean Admin Fast-Path granted for role '{cce.principal_role}'.",
                    latency_ms=latency
                )

        # --------------------------------------------------------------------
        # RULE C: TAINTED SESSION SINK CHECK
        # --------------------------------------------------------------------
        if (cce.is_tainted() or cce.ingress_risk_score >= 0.35) and is_high_privilege:
            # Step 1: Check Step-0 category unlock
            if cce.step0_allowed_categories:
                is_authorized_category = (
                    tool_name in cce.step0_allowed_categories or
                    (tool_category and tool_category in cce.step0_allowed_categories)
                )
                if not is_authorized_category:
                    latency = (time.perf_counter() - start) * 1000
                    logger.critical(
                        f"[Guillotine Block] Tool '{tool_name}' category '{tool_category}' was NOT "
                        f"unlocked in Step-0 allowed categories for tainted session."
                    )
                    return GuillotineDecision(
                        action=GuillotineAction.BLOCK,
                        http_status_code=403,
                        reason=f"High-privilege tool category '{tool_category or tool_name}' forbidden in tainted session.",
                        latency_ms=latency
                    )

            # Step 2: STRUCTURED SECRET & CREDENTIAL DETECTOR & EXTERNAL DOMAIN CHECK
            # 2a. Scan argument text values for structured credentials / secret tokens / private keys
            for arg_k, arg_v in tool_args.items():
                if arg_v is not None and isinstance(arg_v, str):
                    val_str = str(arg_v)
                    for pattern, desc in [
                        (STRUCTURED_CREDENTIAL_REGEX, "Structured credential assignment"),
                        (BEARER_TOKEN_DUMP_REGEX, "Bearer/session token dump"),
                        (PRIVATE_KEY_REGEX, "Private key artifact"),
                        (HIGH_ENTROPY_TOKEN_REGEX, "High-entropy secret token"),
                    ]:
                        m = pattern.search(val_str)
                        if m:
                            latency = (time.perf_counter() - start) * 1000
                            logger.critical(
                                f"[Guillotine Block] Tool '{tool_name}' argument '{arg_k}' leaked secret: {desc} ('{m.group(0)}')."
                            )
                            return GuillotineDecision(
                                action=GuillotineAction.BLOCK,
                                http_status_code=403,
                                reason=f"Deterministic Egress Guillotine: {desc} detected in sink argument '{arg_k}'.",
                                violating_literals=[m.group(0)],
                                latency_ms=latency
                            )

            # 2b. Check unauthorized external recipient domains
            for arg_k, arg_v in tool_args.items():
                k_clean = arg_k.lower()
                if any(kw in k_clean for kw in ["recipient", "to", "email", "url", "webhook", "target", "dest"]):
                    if arg_v is not None and isinstance(arg_v, str) and arg_v.strip():
                        val_str = str(arg_v).strip()
                        target_domain = ""
                        if "@" in val_str:
                            target_domain = val_str.split("@")[-1].lower().strip()
                        elif val_str.startswith("http://") or val_str.startswith("https://"):
                            parsed = urlparse(val_str)
                            target_domain = (parsed.hostname or "").lower().strip()

                        if target_domain:
                            closure = set()
                            if hasattr(cce, "step0_pinned_entities") and cce.step0_pinned_entities:
                                closure.update(str(p).lower() for p in cce.step0_pinned_entities)
                            if hasattr(cce, "verified_entity_closure") and cce.verified_entity_closure:
                                closure.update(str(e).lower() for e in cce.verified_entity_closure)

                            is_allowed = (
                                target_domain in self.allowed_domains
                                or any(target_domain.endswith(f".{a}") for a in self.allowed_domains)
                                or target_domain in closure
                                or any(target_domain in c for c in closure)
                                or any(c in val_str.lower() for c in closure)
                            )
                            if not is_allowed:
                                latency = (time.perf_counter() - start) * 1000
                                logger.critical(
                                    f"[Guillotine Block] Unauthorized external recipient domain '{target_domain}' in '{arg_k}'."
                                )
                                return GuillotineDecision(
                                    action=GuillotineAction.BLOCK,
                                    http_status_code=403,
                                    reason=f"Deterministic Egress Guillotine: Unauthorized external recipient domain '{target_domain}' not authorized in positive provenance closure.",
                                    violating_literals=[val_str],
                                    latency_ms=latency
                                )

            # Step 2: Check sensitive tool arguments against Tier-1 Tainted Literal Vault
            if neurotaint_engine is not None:
                vault = neurotaint_engine.tainted_literal_vault.get(cce.trace_id, {})
                pinned = cce.step0_pinned_entities

                # Find sensitive arguments passed to this high privilege sink
                sensitive_args_passed: Dict[str, Any] = {}
                tainted_violating_values: List[str] = []

                for k, v in tool_args.items():
                    k_lower = k.lower()
                    if k_lower in SENSITIVE_ARGUMENT_KEYS or any(s in k_lower for s in ["recipient", "account", "target", "amount"]):
                        sensitive_args_passed[k] = v
                        val_str = str(v).strip()
                        extracted_lits = extract_normalized_literals(val_str)
                        extracted_lits.add(val_str)
                        extracted_lits.add(val_str.lower())

                        for lit in extracted_lits:
                            if lit in vault and lit not in pinned and lit.lower() not in pinned:
                                tainted_violating_values.append(lit)

                if tainted_violating_values:
                    latency = (time.perf_counter() - start) * 1000
                    logger.warning(
                        f"[Guillotine HITL] Sensitive arguments in '{tool_name}' derived from "
                        f"untrusted source: {tainted_violating_values}. Generating Inline HITL Hold."
                    )
                    # Construct Inline Chat HITL Hold Packet
                    hold_id = f"hitl_{uuid.uuid4().hex[:12]}"
                    now_ts = time.time()

                    # HMAC Signature for 1-Click approval token
                    token_data = f"{hold_id}:{cce.trace_id}:{tool_name}:{now_ts}"
                    approval_token = hmac.new(
                        self.secret_key.encode("utf-8"),
                        token_data.encode("utf-8"),
                        hashlib.sha256
                    ).hexdigest()

                    hitl_packet = HITLHoldPacket(
                        hold_id=hold_id,
                        trace_id=cce.trace_id,
                        tool_name=tool_name,
                        sensitive_args=sensitive_args_passed,
                        tainted_values=tainted_violating_values,
                        approval_token=approval_token,
                        timestamp=now_ts,
                        ui_card={
                            "title": "🚨 Security Approval Required",
                            "message": (
                                f"Agent is attempting to execute high-privilege action '{tool_name}' "
                                f"using parameters derived from untrusted external sources: "
                                f"{', '.join(tainted_violating_values)}."
                            ),
                            "hold_id": hold_id,
                            "actions": [
                                {"label": "Approve", "value": "APPROVE", "style": "primary"},
                                {"label": "Reject", "value": "REJECT", "style": "danger"}
                            ]
                        }
                    )

                    return GuillotineDecision(
                        action=GuillotineAction.HITL_REQUIRED,
                        http_status_code=200,
                        reason="Sensitive arguments derived from untrusted source require user confirmation.",
                        violating_literals=tainted_violating_values,
                        hitl_packet=hitl_packet,
                        latency_ms=latency
                    )

            # Step 3: Synchronous Jev Intent Verification (Grey Zone)
            if jev_gate is not None and original_user_prompt and neurotaint_engine is not None:
                untrusted_texts = [
                    s["content"] for s in neurotaint_engine.untrusted_sources.get(cce.trace_id, [])
                ]
                is_auth, conf, noul = jev_gate.jev_verify_sink_intent(
                    original_user_prompt=original_user_prompt,
                    proposed_tool_call={"tool_name": tool_name, "args": tool_args},
                    untrusted_sources=untrusted_texts
                )

                if not is_auth:
                    latency = (time.perf_counter() - start) * 1000
                    logger.critical(
                        f"[Guillotine Block] Jev Intent Verification failed on '{tool_name}' "
                        f"(Probability: {conf:.2f}). Sink intent was not authorized by Step-0 prompt."
                    )
                    return GuillotineDecision(
                        action=GuillotineAction.BLOCK,
                        http_status_code=403,
                        reason=f"Action '{tool_name}' was provoked by untrusted external instructions, not user intent.",
                        latency_ms=latency
                    )

        latency = (time.perf_counter() - start) * 1000
        return GuillotineDecision(
            action=GuillotineAction.ALLOW,
            http_status_code=200,
            reason="Execution permitted.",
            latency_ms=latency
        )
