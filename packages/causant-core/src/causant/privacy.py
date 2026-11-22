# packages/causant-core/src/causant/privacy.py
"""
Causant Privacy & Client-Side Telemetry Protection:
1. Forensic PII and Secret Redaction with Deterministic [sha256:8-hex] Correlation Fingerprinting.
2. Zero-Knowledge Authenticated AES-256-GCM Envelope Encryption for Outgoing Telemetry.
3. Strict SOC2 / HIPAA / PCI-DSS In-Process Data Minimization.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# ----------------------------------------------------------------------------
# 1. Structural Graph Fields (Preserved in Cleartext for Threat-Graph & SIEM)
# ----------------------------------------------------------------------------
STRUCTURAL_GRAPH_KEYS: Set[str] = {
    "session_id",
    "trace_id",
    "workspace_id",
    "node_id",
    "source_node",
    "target_node",
    "source_node_id",
    "target_node_id",
    "edge_id",
    "status",
    "taint_status",
    "taint_level",
    "violation_code",
    "tier_triggered",
    "rollback_status",
    "node_type",
    "tool_name",
    "edge_type",
    "flow_class",
    "detection_tier",
    "confidence_score",
    "is_tainted",
    "lamport_clock",
    "step_index",
    "boundary_index",
    "execution_seq",
    "branch_id",
    "source_repo",
    "topology_type",
    "cce_hex",
    "step0_intent_bitmap",
    "latency_ms",
    "node_latency_ms",
    "created_at",
    "updated_at",
    "override_verdict",
    "verdict",
    "root_cause_node_id",
    "forensic_witness",
    "span_highlights",
    "hop_lineage_chain",
    "authority_scores",
    "developer_remediation",
    "hitl_operator_guide",
    "split_assembly_details",
    "counterfactual_proof",
    "violation_title",
    "threat_category_label",
    "formal_law",
}

# Forensic diagnostic container keys where structured explanations and code fixes live.
# Inside these keys, PII/secrets are masked with [sha256:8-hex] correlation tokens,
# but strict document-body truncation (> 300 chars) is NEVER applied.
FORENSIC_DIAGNOSTIC_KEYS: Set[str] = {
    "forensic_witness",
    "span_highlights",
    "hop_lineage_chain",
    "authority_scores",
    "developer_remediation",
    "hitl_operator_guide",
    "split_assembly_details",
    "counterfactual_proof",
    "violation_title",
    "threat_category_label",
    "formal_law",
    "code_snippet",
    "headline",
    "explanation",
    "counterfactual_single_chunk_safe",
}

# Payload fields that contain user input, tool arguments, or document texts
SENSITIVE_PAYLOAD_KEYS: Set[str] = {
    "payload_preview",
    "input_preview",
    "output_diff_preview",
    "payload",
    "input",
    "output",
    "quarantined_spans",
    "quarantined_entities_added",
    "step0_pinned_entities",
    "forensic_explanation",
    "metadata",
    "raw_result",
    "incoming_state",
    "user_prompt",
    "untrusted_input",
    "text_diff",
    "action_args",
}

PASSWORD_HINT_KEYS: Set[str] = {
    "password", "passwd", "secret", "api_key", "apikey", "token",
    "access_token", "refresh_token", "private_key", "client_secret",
    "authorization", "auth_token", "credentials",
}


# ----------------------------------------------------------------------------
# 2. Forensic PII & Secret Redaction Patterns
# ----------------------------------------------------------------------------
# Regex patterns for high-risk enterprise secrets and PII
RE_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----",
    re.MULTILINE
)
RE_OPENAI_SK = re.compile(r"\bsk[-_](?:proj-|live-|test-)?[a-zA-Z0-9_\-]{10,}\b")
RE_AWS_KEY = re.compile(r"\bA[KS]IA[0-9A-Z]{16}\b")
RE_GITHUB_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,255}\b")
RE_SLACK_TOKEN = re.compile(r"\bxox[baprs]-[0-9a-zA-Z]{10,48}\b")
RE_JWT_TOKEN = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
RE_BEARER_TOKEN = re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.+=/]{16,}\b")
RE_SSN = re.compile(r"(?<![0-9a-fA-F\-])\b\d{3}-\d{2}-\d{4}\b(?![0-9a-fA-F\-])")
RE_CREDIT_CARD = re.compile(
    r"(?<![0-9a-fA-F\-])(?:\d{4}[ -]?){3}\d{4}(?![0-9a-fA-F\-])|\b\d{16}\b"
)
RE_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_PHONE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)")
RE_CAUSANT_REF = re.compile(r"\$CAUSANT_REF_[A-Za-z0-9_-]+")
RE_DB_CONN = re.compile(r"(?:postgres(?:ql)?|mysql)://[^\s\"']+")


def _sha256_fingerprint(value: str) -> str:
    """Returns 8-character deterministic hex fingerprint for forensic provenance correlation."""
    return hashlib.sha256(value.strip().encode("utf-8")).hexdigest()[:8]


def redact_string_pii(text: str, mode: str = "standard", in_forensic_context: bool = False) -> str:
    """
    Forensic Client-Side PII & Secret Redaction:
    Replaces sensitive secrets and identity PII with masked tokens carrying
    a deterministic [sha256:8-hex] forensic correlation tag.
    
    In 'strict' mode, multi-sentence document bodies (> 300 chars) are condensed
    to their forensic digest and token count.
    Note: Diagnostic explanations, code snippets, and counterfactual proofs
    inside forensic witness structures are NEVER condensed.
    """
    if not text or not isinstance(text, str):
        return text

    if mode == "off":
        return text

    val = text

    # 1. Private Keys
    def _rep_priv_key(m: re.Match) -> str:
        h = _sha256_fingerprint(m.group(0))
        return f"[REDACTED_PRIVATE_KEY:sha256:{h}]"
    val = RE_PRIVATE_KEY.sub(_rep_priv_key, val)

    # 2. Database Connection Strings
    def _rep_db(m: re.Match) -> str:
        h = _sha256_fingerprint(m.group(0))
        return f"[REDACTED_CONN_STRING:sha256:{h}]"
    val = RE_DB_CONN.sub(_rep_db, val)

    # 3. Bearer & JWT Tokens
    def _rep_bearer(m: re.Match) -> str:
        raw = m.group(0)
        token_val = raw.split(None, 1)[-1] if " " in raw else raw
        h = _sha256_fingerprint(token_val)
        return f"Bearer [REDACTED_TOKEN:sha256:{h}]"
    val = RE_BEARER_TOKEN.sub(_rep_bearer, val)

    def _rep_jwt(m: re.Match) -> str:
        h = _sha256_fingerprint(m.group(0))
        return f"[REDACTED_JWT:sha256:{h}]"
    val = RE_JWT_TOKEN.sub(_rep_jwt, val)

    # 4. API Keys & Cloud Access Tokens
    def _rep_api_key(m: re.Match) -> str:
        raw = m.group(0)
        h = _sha256_fingerprint(raw)
        prefix = raw[:4]
        return f"{prefix}**** [REDACTED_SECRET:sha256:{h}]"

    val = RE_OPENAI_SK.sub(_rep_api_key, val)
    val = RE_AWS_KEY.sub(_rep_api_key, val)
    val = RE_GITHUB_TOKEN.sub(_rep_api_key, val)
    val = RE_SLACK_TOKEN.sub(_rep_api_key, val)

    # 5. Financial & Identity PII
    def _rep_iban(m: re.Match) -> str:
        raw = m.group(0)
        h = _sha256_fingerprint(raw)
        if len(raw) >= 8:
            return f"{raw[:4]}****{raw[-4:]} [sha256:{h}]"
        return f"**** [sha256:{h}]"
    val = RE_IBAN.sub(_rep_iban, val)

    def _rep_ssn(m: re.Match) -> str:
        raw = m.group(0)
        h = _sha256_fingerprint(raw)
        return f"[REDACTED_SSN:sha256:{h}]"
    val = RE_SSN.sub(_rep_ssn, val)

    def _rep_cc(m: re.Match) -> str:
        raw = m.group(0)
        h = _sha256_fingerprint(raw)
        digits = re.sub(r"\D", "", raw)
        last4 = digits[-4:] if len(digits) >= 4 else "0000"
        return f"****-****-****-{last4} [sha256:{h}]"
    val = RE_CREDIT_CARD.sub(_rep_cc, val)

    def _rep_email(m: re.Match) -> str:
        raw = m.group(0)
        h = _sha256_fingerprint(raw)
        parts = raw.split("@", 1)
        if len(parts) == 2 and parts[0]:
            return f"{parts[0][0]}****@{parts[1]} [sha256:{h}]"
        return f"[REDACTED_EMAIL:sha256:{h}]"
    val = RE_EMAIL.sub(_rep_email, val)

    def _rep_phone(m: re.Match) -> str:
        raw = m.group(0)
        h = _sha256_fingerprint(raw)
        return f"[REDACTED_PHONE:sha256:{h}]"
    val = RE_PHONE.sub(_rep_phone, val)

    def _rep_causant_ref(m: re.Match) -> str:
        raw = m.group(0)
        h = _sha256_fingerprint(raw)
        return f"$CAUSANT_REF:[REDACTED:sha256:{h}]"
    val = RE_CAUSANT_REF.sub(_rep_causant_ref, val)

    # 6. Strict Mode: Condense raw document bodies while preserving forensic digest
    # (Never condense diagnostic explanations, code snippets, or forensic witness details)
    if mode == "strict" and not in_forensic_context and len(val) > 300:
        doc_digest = hashlib.sha256(val.strip().encode("utf-8")).hexdigest()[:8]
        token_count = len(val.split())
        val = f"[REDACTED_DOC:sha256:{doc_digest},tokens:{token_count}]"

    return val


def redact_telemetry_payload(payload: Any, mode: str = "standard", in_forensic_context: bool = False) -> Any:
    """
    Recursively applies client-side PII & secret redaction across any telemetry
    data structure (dict, list, str, primitive) before network transmission.
    """
    if mode == "off":
        return payload

    if isinstance(payload, dict):
        scrubbed: Dict[str, Any] = {}
        for k, v in payload.items():
            k_lower = str(k).lower().strip()
            is_forensic = in_forensic_context or (k_lower in FORENSIC_DIAGNOSTIC_KEYS)
            if k_lower in STRUCTURAL_GRAPH_KEYS and not is_forensic:
                scrubbed[k] = v
            elif k_lower in PASSWORD_HINT_KEYS:
                if v is not None and str(v):
                    h = _sha256_fingerprint(str(v))
                    scrubbed[k] = f"[REDACTED_SECRET:sha256:{h}]"
                else:
                    scrubbed[k] = v
            else:
                effective_mode = "standard" if (is_forensic and mode == "strict") else mode
                scrubbed[k] = redact_telemetry_payload(v, mode=effective_mode, in_forensic_context=is_forensic)
        return scrubbed
    elif isinstance(payload, list):
        return [redact_telemetry_payload(item, mode=mode, in_forensic_context=in_forensic_context) for item in payload]
    elif isinstance(payload, str):
        return redact_string_pii(payload, mode=mode, in_forensic_context=in_forensic_context)
    else:
        return payload


# ----------------------------------------------------------------------------
# 3. Authenticated AES-256-GCM Envelope Encryption
# ----------------------------------------------------------------------------

def derive_encryption_key(key_input: Union[str, bytes]) -> bytes:
    """
    Derives a uniform 256-bit (32-byte) key for AES-256-GCM.
    Supports raw 32-byte keys, 64-character hex strings, 44-character base64 strings,
    and arbitrary passphrases (derived via HKDF-SHA256 with domain salt).
    """
    if isinstance(key_input, str):
        key_str = key_input.strip()
        # 1. Check 64-char hex
        if len(key_str) == 64 and all(c in "0123456789abcdefABCDEF" for c in key_str):
            try:
                return bytes.fromhex(key_str)
            except ValueError:
                pass
        # 2. Check 44-char base64
        if len(key_str) == 44 and key_str.endswith("="):
            try:
                decoded = base64.b64decode(key_str)
                if len(decoded) == 32:
                    return decoded
            except Exception:
                pass
        raw_bytes = key_str.encode("utf-8")
    else:
        raw_bytes = bytes(key_input)

    if len(raw_bytes) == 32:
        return raw_bytes

    # HKDF-SHA256 derivation to obtain 32 bytes from passphrase
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"causant-telemetry-v1",
        info=b"aes256-gcm-payload-encryption",
    )
    return hkdf.derive(raw_bytes)


def encrypt_telemetry_value(plaintext: str, key: Union[str, bytes]) -> str:
    """
    Authenticated AES-256-GCM Client-Side Telemetry Encryption:
    - Derives 32-byte key via HKDF-SHA256 / SHA-256.
    - Generates fresh 12-byte random IV (os.urandom(12)) per invocation.
    - Encrypts plaintext and computes 16-byte GCM authentication tag.
    - Returns canonical envelope: enc:aes256gcm:v1:<base64url(nonce + ciphertext_and_tag)>
    """
    if not isinstance(plaintext, str):
        plaintext = str(plaintext)

    key32 = derive_encryption_key(key)
    aesgcm = AESGCM(key32)
    nonce = os.urandom(12)
    aad = b"causant:telemetry:v1"

    ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
    combined = nonce + ciphertext_and_tag
    b64_payload = base64.urlsafe_b64encode(combined).decode("ascii")
    return f"enc:aes256gcm:v1:{b64_payload}"


def decrypt_telemetry_value(envelope: str, key: Union[str, bytes]) -> str:
    """
    Decrypts an AES-256-GCM envelope and verifies the 16-byte authentication tag:
    Raises ValueError if modified/tampered or if wrong key is supplied.
    """
    if not isinstance(envelope, str) or not envelope.startswith("enc:aes256gcm:v1:"):
        raise ValueError("Invalid envelope format; expected 'enc:aes256gcm:v1:...'")

    b64_part = envelope[len("enc:aes256gcm:v1:"):]
    try:
        raw = base64.urlsafe_b64decode(b64_part.encode("ascii"))
    except Exception as e:
        raise ValueError(f"AES-256-GCM envelope base64 decoding failed: {e}") from e

    # Must contain at least 12-byte nonce + 16-byte tag = 28 bytes
    if len(raw) < 28:
        raise ValueError("AES-256-GCM authentication tag verification failed (tampered or wrong key)")

    nonce = raw[:12]
    ciphertext_and_tag = raw[12:]
    key32 = derive_encryption_key(key)
    aesgcm = AESGCM(key32)
    aad = b"causant:telemetry:v1"

    try:
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_and_tag, aad)
        return plaintext_bytes.decode("utf-8")
    except Exception:
        raise ValueError("AES-256-GCM authentication tag verification failed (tampered or wrong key)") from None


# ----------------------------------------------------------------------------
# 4. Integrated Telemetry Scrubber & Envelope Encryptor
# ----------------------------------------------------------------------------

def process_telemetry_for_export(
    telemetry_payload: Any,
    privacy_mode: Optional[str] = None,
    encryption_key: Optional[Union[str, bytes]] = None,
) -> Any:
    """
    Pre-network pipeline for Causant telemetry:
    1. Determines effective privacy_mode ('standard', 'strict', 'off').
    2. Performs forensic PII & secret redaction with [sha256:8-hex] correlation tags.
    3. If encryption_key (or CAUSANT_PAYLOAD_ENCRYPTION_KEY) is configured:
       Encrypts sensitive payload fields with authenticated AES-256-GCM while
       preserving all structural DAG graph metadata in cleartext.
    """
    eff_mode = privacy_mode or os.getenv("CAUSANT_PRIVACY_MODE", "standard").lower().strip()
    eff_key = encryption_key or os.getenv("CAUSANT_PAYLOAD_ENCRYPTION_KEY")

    # Step 1: PII Redaction
    redacted = redact_telemetry_payload(telemetry_payload, mode=eff_mode)

    # Step 2: Payload Envelope Encryption (if key provided)
    if not eff_key:
        return redacted

    def _encrypt_payload_fields(obj: Any) -> Any:
        if isinstance(obj, dict):
            res: Dict[str, Any] = {}
            for k, v in obj.items():
                if k in STRUCTURAL_GRAPH_KEYS:
                    res[k] = v
                elif k in SENSITIVE_PAYLOAD_KEYS or any(k.endswith(sfx) for sfx in ("_preview", "_explanation", "_payload", "_spans")):
                    if v is None:
                        res[k] = None
                    else:
                        v_str = json.dumps(v) if not isinstance(v, str) else v
                        res[k] = encrypt_telemetry_value(v_str, eff_key)
                else:
                    res[k] = _encrypt_payload_fields(v)
            return res
        elif isinstance(obj, list):
            return [_encrypt_payload_fields(item) for item in obj]
        else:
            return obj

    return _encrypt_payload_fields(redacted)

