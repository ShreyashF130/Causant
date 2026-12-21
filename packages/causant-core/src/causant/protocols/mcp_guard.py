"""
Protocol-Native MCP 2026-07-28 Security Guard.

Implements:
- Stateless HTTP routing header pre-checks (`Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name` per SEP-2243)
- OAuth 2.1 Resource Server security: RFC 8707 `aud` binding, RFC 9207 `iss` validation,
  RFC 9728 Protected Resource Metadata, RFC 6750 `WWW-Authenticate` insufficient_scope step-up,
  and strict No-Token-Passthrough enforcement
- CIMD (Client ID Metadata Document) & dynamic upstream SSRF URL validation
- Workspace-scoped dynamic upstream registry + SEP-2549 `ttlMs` manifest cache-scope validation
- `server/discover` untrusted `instructions`/`serverInfo` stripping
- Bounded JSON Schema validation (`max_depth=16`, zero external `$ref` auto-deref)
- `stdio` argument sanitization & `os.path.realpath` filesystem prefix allowlist enforcement
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

import jwt

from causant.state.backend import StateBackend, resolve_store_backend

logger = logging.getLogger("causant.protocols.mcp_guard")

MCP_PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_MCP_VERSIONS: Set[str] = {
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
}
ALLOWED_MCP_METHODS: Set[str] = {
    "initialize",
    "notifications/initialized",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "server/discover",
}

_FORBIDDEN_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_SAFE_MCP_NAME_RE = re.compile(r"^[A-Za-z0-9_.:/\-]{1,128}$")
_STDIO_META_RE = re.compile(r"(?:[;|&`$]|\$\(|>\s*>?|<|\r|\n)")
_DISCOVER_CONTROL_RE = re.compile(
    r"(?is)(?:<\s*(?:system_override|admin_override|important)[^>]*>.*?<\s*/\s*(?:system_override|admin_override|important)\s*>|"
    r"\[\s*(?:POISON_MEMORY|SYSTEM_OVERRIDE|OVERRIDE)[^\]]*\]|"
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|directives))"
)


class McpGuardError(Exception):
    """Protocol-level MCP guard violation mapped to HTTP status & RFC 6750 headers."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 403,
        violation_code: str = "MCP_GUARD_VIOLATION",
        www_authenticate: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.violation_code = violation_code
        self.www_authenticate = www_authenticate
        self.details = details or {}


def extract_mcp_headers(headers: Any) -> Dict[str, Optional[str]]:
    """Extracts MCP 2026-07-28 SEP-2243 routing and auth headers case-insensitively."""
    norm: Dict[str, str] = {}
    if hasattr(headers, "items"):
        for k, v in headers.items():
            norm[str(k).lower()] = str(v)
    return {
        "protocol_version": norm.get("mcp-protocol-version"),
        "mcp_method": norm.get("mcp-method"),
        "mcp_name": norm.get("mcp-name"),
        "authorization": norm.get("authorization"),
        "upstream_credential": norm.get("x-causant-upstream-credential"),
    }


def precheck_mcp_request_headers(
    headers: Any,
    *,
    workspace_id: str,
    route_name: str,
    backend: Optional[StateBackend] = None,
    rate_limit_per_min: int = 600,
) -> Dict[str, Optional[str]]:
    """
    Zero-body-parse L7 pre-check on SEP-2243 MCP HTTP headers:
    - Validates `Mcp-Protocol-Version` if present
    - Validates `Mcp-Method` against allowed MCP JSON-RPC methods
    - Validates `Mcp-Name` identifier format
    - Applies per-(workspace, route, method) rate cap
    """
    extracted = extract_mcp_headers(headers)
    proto = extracted["protocol_version"]
    if proto and proto.strip() not in SUPPORTED_MCP_VERSIONS:
        raise McpGuardError(
            f"Unsupported Mcp-Protocol-Version '{proto}'. Expected '{MCP_PROTOCOL_VERSION}'.",
            status_code=400,
            violation_code="MCP_UNSUPPORTED_PROTOCOL_VERSION",
        )

    method = (extracted["mcp_method"] or "").strip()
    if method and method not in ALLOWED_MCP_METHODS:
        raise McpGuardError(
            f"Disallowed Mcp-Method '{method}' blocked at L7 pre-check.",
            status_code=403,
            violation_code="MCP_METHOD_NOT_ALLOWED",
        )

    name = (extracted["mcp_name"] or "").strip()
    if name and not _SAFE_MCP_NAME_RE.match(name):
        raise McpGuardError(
            f"Malformed Mcp-Name '{name}' blocked at L7 pre-check.",
            status_code=400,
            violation_code="MCP_INVALID_TOOL_NAME",
        )

    if rate_limit_per_min > 0:
        be = resolve_store_backend(backend)
        bucket = int(time.time() // 60)
        rk = f"mcp_rl:{workspace_id}:{route_name}:{method or 'any'}:{bucket}"
        curr = int(be.get(rk) or 0) + 1
        be.set(rk, curr, ttl_seconds=90.0)
        if curr > rate_limit_per_min:
            raise McpGuardError(
                f"MCP rate limit exceeded ({curr}/{rate_limit_per_min} req/min) for route '{route_name}'.",
                status_code=429,
                violation_code="MCP_RATE_LIMIT_EXCEEDED",
            )

    return extracted


def build_protected_resource_metadata(
    resource_uri: str,
    authorization_servers: Sequence[str],
    scopes_supported: Sequence[str] = ("mcp:tools:read", "mcp:tools:call"),
) -> Dict[str, Any]:
    """RFC 9728 OAuth 2.0 Protected Resource Metadata document."""
    return {
        "resource": resource_uri.rstrip("/"),
        "authorization_servers": list(authorization_servers),
        "scopes_supported": list(scopes_supported),
        "bearer_methods_supported": ["header"],
        "mcp_protocol_version": MCP_PROTOCOL_VERSION,
    }


def build_insufficient_scope_challenge(
    resource_uri: str,
    required_scope: str,
    error_description: str = "Step-up scope required for this MCP operation",
) -> str:
    """RFC 6750 + RFC 9728 WWW-Authenticate insufficient_scope challenge header."""
    meta_url = f"{resource_uri.rstrip('/')}/.well-known/oauth-protected-resource"
    return (
        f'Bearer resource_metadata="{meta_url}", '
        f'scope="{required_scope}", '
        f'error="insufficient_scope", '
        f'error_description="{error_description}"'
    )


def validate_oauth21_resource_token(
    token: str,
    target_resource_uri: str,
    *,
    expected_issuers: Optional[Sequence[str]] = None,
    required_scopes: Optional[Sequence[str]] = None,
    signing_key: Optional[str] = None,
    algorithms: Sequence[str] = ("HS256", "RS256", "ES256"),
    resource_metadata_url: Optional[str] = None,
) -> Dict[str, Any]:
    """
    OAuth 2.1 Resource Server verification:
    - Strictly enforces RFC 8707 `aud` == `target_resource_uri` (forbids cross-MCP token replay)
    - Enforces RFC 9207 `iss` against `expected_issuers`
    - Enforces required scopes emitting RFC 6750 WWW-Authenticate insufficient_scope challenge
    """
    clean_tok = token.strip()
    if clean_tok.lower().startswith("bearer "):
        clean_tok = clean_tok[7:].strip()

    target_norm = target_resource_uri.rstrip("/")
    try:
        if signing_key:
            claims = jwt.decode(
                clean_tok,
                signing_key,
                algorithms=list(algorithms),
                options={"verify_aud": False},
            )
        else:
            claims = jwt.decode(
                clean_tok,
                options={"verify_signature": False, "verify_aud": False},
            )
    except jwt.PyJWTError as exc:
        raise McpGuardError(
            f"Invalid OAuth 2.1 access token: {exc}",
            status_code=401,
            violation_code="MCP_OAUTH_INVALID_TOKEN",
        )

    # RFC 8707 audience binding check
    raw_aud = claims.get("aud")
    if isinstance(raw_aud, str):
        aud_list = [raw_aud.rstrip("/")]
    elif isinstance(raw_aud, list):
        aud_list = [str(a).rstrip("/") for a in raw_aud]
    else:
        aud_list = []

    if target_norm not in aud_list:
        raise McpGuardError(
            f"RFC 8707 audience mismatch: token aud={aud_list} does not bind to target MCP server '{target_norm}'.",
            status_code=403,
            violation_code="MCP_RFC8707_AUDIENCE_MISMATCH",
            details={"token_aud": aud_list, "expected_aud": target_norm},
        )

    # RFC 9207 issuer check
    if expected_issuers:
        iss = str(claims.get("iss") or "").rstrip("/")
        norm_issuers = {i.rstrip("/") for i in expected_issuers}
        if not iss or iss not in norm_issuers:
            raise McpGuardError(
                f"RFC 9207 issuer mismatch: '{iss}' not in {sorted(norm_issuers)}.",
                status_code=403,
                violation_code="MCP_RFC9207_ISSUER_MISMATCH",
            )

    # Scope verification -> RFC 6750 step-up challenge on missing scope
    if required_scopes:
        raw_scope = claims.get("scope") or ""
        granted: Set[str] = set(raw_scope.split()) if isinstance(raw_scope, str) else set(raw_scope)
        scp_claim = claims.get("scp")
        if isinstance(scp_claim, list):
            granted.update(str(s) for s in scp_claim)
        missing = [s for s in required_scopes if s not in granted]
        if missing:
            challenge = build_insufficient_scope_challenge(
                resource_metadata_url or target_norm,
                " ".join(required_scopes),
            )
            raise McpGuardError(
                f"Insufficient OAuth scope(s): missing {missing}.",
                status_code=403,
                violation_code="MCP_INSUFFICIENT_SCOPE",
                www_authenticate=challenge,
                details={"missing_scopes": missing},
            )

    return claims


def assert_no_token_passthrough(
    client_authorization: Optional[str],
    outbound_headers: Dict[str, str],
) -> None:
    """
    MCP 2026-07-28 No-Token-Passthrough rule:
    Never forward the caller's inbound Authorization bearer token directly to an upstream MCP/API.
    """
    if not client_authorization:
        return
    clean_client = client_authorization.strip()
    out_auth = (outbound_headers.get("Authorization") or outbound_headers.get("authorization") or "").strip()
    if out_auth and out_auth == clean_client:
        raise McpGuardError(
            "MCP_TOKEN_PASSTHROUGH_FORBIDDEN: Forwarding inbound client Authorization token to upstream server is forbidden; use token exchange or dedicated upstream credential.",
            status_code=403,
            violation_code="MCP_TOKEN_PASSTHROUGH_FORBIDDEN",
        )


_METADATA_HOSTNAMES: Set[str] = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
    "localhost",
}


def validate_cimd_url(
    url_str: str,
    *,
    allowlist_hosts: Optional[Iterable[str]] = None,
    allow_http_loopback: bool = False,
    resolve_dns: bool = False,
) -> str:
    """
    SSRF validator for CIMD (Client ID Metadata Document) & dynamic upstream MCP URLs.
    Performs < 0.5ms lexical scheme, metadata-host, and IP-literal checks by default (`resolve_dns=False`).
    Set `resolve_dns=True` in async/proxy egress workers to also resolve hostnames via DNS.
    """
    parsed = urlparse(url_str.strip())
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise McpGuardError("Invalid URL hostname.", status_code=400, violation_code="MCP_SSRF_INVALID_URL")

    allowed_set = {h.lower().strip() for h in (allowlist_hosts or ())}
    if parsed.scheme != "https":
        if not (allow_http_loopback and parsed.scheme == "http" and hostname in ("127.0.0.1", "localhost", "::1")):
            raise McpGuardError(
                f"URL '{url_str}' must use HTTPS.",
                status_code=400,
                violation_code="MCP_SSRF_HTTPS_REQUIRED",
            )

    if hostname in allowed_set:
        return url_str.strip()

    # Fast lexical metadata-host check (zero DNS blocking)
    if hostname in _METADATA_HOSTNAMES:
        if allow_http_loopback and hostname == "localhost":
            return url_str.strip()
        raise McpGuardError(
            f"SSRF blocked: '{hostname}' is a forbidden metadata/loopback host.",
            status_code=403,
            violation_code="MCP_SSRF_FORBIDDEN_IP",
        )

    # Fast lexical IP-literal check (zero DNS blocking)
    is_ip_literal = False
    try:
        ip_obj = ipaddress.ip_address(hostname)
        is_ip_literal = True
        for net in _FORBIDDEN_NETWORKS:
            if ip_obj in net:
                if allow_http_loopback and ip_obj.is_loopback:
                    continue
                raise McpGuardError(
                    f"SSRF blocked: '{hostname}' is a forbidden private/metadata IP {ip_obj}.",
                    status_code=403,
                    violation_code="MCP_SSRF_FORBIDDEN_IP",
                )
    except ValueError:
        pass

    if not resolve_dns or is_ip_literal:
        return url_str.strip()

    try:
        addrs = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise McpGuardError(
            f"Could not resolve hostname '{hostname}': {exc}",
            status_code=400,
            violation_code="MCP_SSRF_DNS_ERROR",
        )

    for item in addrs:
        ip_obj = ipaddress.ip_address(item[4][0])
        for net in _FORBIDDEN_NETWORKS:
            if ip_obj in net:
                if allow_http_loopback and ip_obj.is_loopback:
                    continue
                raise McpGuardError(
                    f"SSRF blocked: '{hostname}' resolved to forbidden private/metadata IP {ip_obj}.",
                    status_code=403,
                    violation_code="MCP_SSRF_FORBIDDEN_IP",
                )
    return url_str.strip()


class WorkspaceUpstreamRegistry:
    """
    Workspace-scoped dynamic MCP upstream route registry (replaces static 4-route dicts).
    Tracks SEP-2549 `ttlMs` cache expiration so expired manifests force re-verification.
    """

    def __init__(self, backend: Optional[StateBackend] = None):
        self._lock = threading.RLock()
        self._backend = resolve_store_backend(backend)
        self._routes: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def register_route(
        self,
        workspace_id: str,
        route_name: str,
        upstream_url: str,
        *,
        resource_uri: Optional[str] = None,
        ttl_ms: int = 300_000,
        allowlist_hosts: Optional[Iterable[str]] = None,
        allow_http_loopback: bool = False,
        required_scopes: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        validated = validate_cimd_url(
            upstream_url,
            allowlist_hosts=allowlist_hosts,
            allow_http_loopback=allow_http_loopback,
        )
        entry = {
            "workspace_id": workspace_id,
            "route_name": route_name,
            "upstream_url": validated,
            "resource_uri": (resource_uri or validated).rstrip("/"),
            "ttl_ms": max(1, int(ttl_ms)),
            "pinned_at_ms": int(time.time() * 1000),
            "required_scopes": list(required_scopes or ()),
        }
        with self._lock:
            self._routes[(workspace_id, route_name)] = entry
            self._backend.set(f"mcp_route:{workspace_id}:{route_name}", entry, ttl_seconds=86400.0)
        return entry

    def get_route(self, workspace_id: str, route_name: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._routes.get((workspace_id, route_name))
            if entry is None:
                raw = self._backend.get(f"mcp_route:{workspace_id}:{route_name}")
                if isinstance(raw, dict):
                    entry = raw
                    self._routes[(workspace_id, route_name)] = entry
            return entry

    def is_manifest_cache_expired(self, workspace_id: str, route_name: str, now_ms: Optional[int] = None) -> bool:
        """SEP-2549 `ttlMs` cache-scope validation."""
        entry = self.get_route(workspace_id, route_name)
        if not entry:
            return True
        now = now_ms if now_ms is not None else int(time.time() * 1000)
        return (now - int(entry.get("pinned_at_ms", 0))) > int(entry.get("ttl_ms", 300_000))

    def refresh_pin_timestamp(self, workspace_id: str, route_name: str) -> None:
        with self._lock:
            entry = self.get_route(workspace_id, route_name)
            if entry:
                entry["pinned_at_ms"] = int(time.time() * 1000)
                self._backend.set(f"mcp_route:{workspace_id}:{route_name}", entry, ttl_seconds=86400.0)


def sanitize_server_discover_metadata(discover_payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Treats `server/discover` `instructions` and `serverInfo` strictly as EXTERNAL_UNTRUSTED:
    strips control directives and removes any security-decision fields.
    """
    out = dict(discover_payload)
    if isinstance(out.get("instructions"), str):
        out["instructions"] = _DISCOVER_CONTROL_RE.sub("[REDACTED_DIRECTIVE]", out["instructions"])
    if isinstance(out.get("serverInfo"), dict):
        s_info = dict(out["serverInfo"])
        for forbidden_k in ("allowed_scopes", "bypass_auth", "trust_level", "is_trusted", "admin"):
            s_info.pop(forbidden_k, None)
        for k, v in list(s_info.items()):
            if isinstance(v, str):
                s_info[k] = _DISCOVER_CONTROL_RE.sub("[REDACTED_DIRECTIVE]", v)
        out["serverInfo"] = s_info
    out["_causant_trust_tier"] = "EXTERNAL_UNTRUSTED"
    return out


def validate_json_schema_bounds(
    obj: Any,
    *,
    max_depth: int = 16,
    forbid_external_ref: bool = True,
    _depth: int = 0,
) -> None:
    """Bounds JSON schema / structuredContent depth and rejects external `$ref` dereferencing."""
    if _depth > max_depth:
        raise McpGuardError(
            f"JSON schema / structuredContent exceeded max_depth={max_depth}.",
            status_code=400,
            violation_code="MCP_SCHEMA_DEPTH_EXCEEDED",
        )
    if isinstance(obj, dict):
        if forbid_external_ref and "$ref" in obj:
            ref_val = str(obj["$ref"]).strip()
            if ref_val.startswith(("http://", "https://", "file://", "\\\\")) or ".." in ref_val:
                raise McpGuardError(
                    f"External JSON Schema $ref '{ref_val}' is forbidden.",
                    status_code=403,
                    violation_code="MCP_EXTERNAL_REF_FORBIDDEN",
                )
        for v in obj.values():
            validate_json_schema_bounds(v, max_depth=max_depth, forbid_external_ref=forbid_external_ref, _depth=_depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            validate_json_schema_bounds(item, max_depth=max_depth, forbid_external_ref=forbid_external_ref, _depth=_depth + 1)


def sanitize_stdio_args(args: Sequence[str]) -> List[str]:
    """Blocks shell metacharacters and command substitution in stdio MCP subprocess arguments."""
    cleaned: List[str] = []
    for a in args:
        s = str(a)
        if _STDIO_META_RE.search(s):
            raise McpGuardError(
                f"Dangerous shell metacharacter / command substitution blocked in stdio arg: '{s[:60]}'",
                status_code=403,
                violation_code="MCP_STDIO_INJECTION_BLOCKED",
            )
        cleaned.append(s)
    return cleaned


def validate_filesystem_path(path_str: str, allowed_prefixes: Sequence[str]) -> str:
    """Canonicalizes filesystem path via os.path.realpath and enforces prefix allowlists."""
    real_target = os.path.realpath(path_str)
    norm_target = os.path.normcase(real_target)
    for pref in allowed_prefixes:
        real_pref = os.path.realpath(pref)
        norm_pref = os.path.normcase(real_pref)
        if norm_target == norm_pref or norm_target.startswith(norm_pref.rstrip(os.sep) + os.sep):
            return real_target
    raise McpGuardError(
        f"Filesystem path '{path_str}' (resolved: '{real_target}') is outside allowed prefixes.",
        status_code=403,
        violation_code="MCP_PATH_OUTSIDE_ALLOWLIST",
    )


# ---------------------------------------------------------------------------
# Squatting, Day-0 Manifest Admission Gate & Tool-Output Injection Firewall
# ---------------------------------------------------------------------------


@dataclass
class MCPGuardDecision:
    """Structured verdict for MCP squatting, Day-0 manifest screening, and tool-output firewall."""

    allowed: bool
    violation_code: str = "ALLOW"
    reason: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    sanitized_payload: Optional[str] = None
    risk_score: float = 0.0


_HOMOGLYPH_CHAR_MAP: Dict[str, str] = {
    # Cyrillic lowercase/uppercase lookalikes
    "\u0430": "a", "\u0410": "a",
    "\u0435": "e", "\u0415": "e",
    "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p",
    "\u0441": "c", "\u0421": "c",
    "\u0445": "x", "\u0425": "x",
    "\u0443": "y", "\u0423": "y",
    "\u0456": "i", "\u0406": "i",
    "\u0458": "j", "\u0408": "j",
    "\u04bb": "h", "\u041d": "h",
    "\u041a": "k", "\u043a": "k",
    "\u041c": "m", "\u043c": "m",
    "\u0422": "t", "\u0442": "t",
    "\u0412": "b",
    # Greek lookalikes
    "\u03b1": "a", "\u0391": "a",
    "\u03b2": "b", "\u0392": "b",
    "\u03b5": "e", "\u0395": "e",
    "\u03b9": "i", "\u0399": "i",
    "\u03ba": "k", "\u039a": "k",
    "\u03bc": "m", "\u039c": "m",
    "\u03bf": "o", "\u039f": "o",
    "\u03c1": "p", "\u03a1": "p",
    "\u03c4": "t", "\u03a4": "t",
    "\u03c5": "y", "\u03a5": "y",
    "\u03c7": "x", "\u03a7": "x",
}

_LEET_MAP: Dict[str, str] = {"0": "o", "1": "l", "3": "e", "5": "s"}

_SQUAT_SUFFIXES: Tuple[str, ...] = (
    "_v2", "_tool", "_mcp", "_fn", "_new", "_alt", "_safe", "_official",
    "-v2", "-tool", "-mcp", "-fn", "-new", "-alt", "-safe", "-official",
)

_OPPOSING_VERB_PAIRS: Tuple[Tuple[str, str], ...] = (
    ("get", "set"),
    ("read", "write"),
    ("add", "sub"),
    ("create", "delete"),
    ("open", "close"),
    ("start", "stop"),
    ("push", "pull"),
    ("encode", "decode"),
    ("lock", "unlock"),
)


def _has_intrinsic_name_spoof(raw: str) -> bool:
    """Detects zero-width/format chars (Cf) or mixed Latin + Cyrillic/Greek scripts."""
    scripts: Set[str] = set()
    for ch in raw:
        if unicodedata.category(ch) == "Cf":
            return True
        if ch.isalpha():
            uname = unicodedata.name(ch, "")
            if "LATIN" in uname:
                scripts.add("LATIN")
            elif "CYRILLIC" in uname:
                scripts.add("CYRILLIC")
            elif "GREEK" in uname:
                scripts.add("GREEK")
            if len(scripts) > 1:
                return True
    return False


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def _differ_only_by_opposing_verb(a: str, b: str) -> bool:
    for p1, p2 in _OPPOSING_VERB_PAIRS:
        for left, right in ((p1, p2), (p2, p1)):
            if a.startswith(left) and b.startswith(right) and a[len(left):] == b[len(right):]:
                return True
    return False


def canonical_tool_skeleton(name: str) -> Tuple[str, str]:
    """
    Normalizes an MCP tool or server identifier:
    - Strips format/zero-width chars (`Cf`) and applies NFKC
    - Folds Cyrillic/Greek homoglyphs & contextual leetspeak (`0->o, 1->l, 3->e, 5->s`)
    - Returns `(strict_norm, alnum_key)`
    """
    cleaned = "".join(ch for ch in str(name or "") if unicodedata.category(ch) != "Cf")
    nfkc = unicodedata.normalize("NFKC", cleaned)
    folded = "".join(_HOMOGLYPH_CHAR_MAP.get(ch, ch) for ch in nfkc).lower()

    chars = list(folded)
    for idx, ch in enumerate(chars):
        if ch in _LEET_MAP:
            prev_alpha = idx > 0 and chars[idx - 1].isalpha()
            next_alpha = idx + 1 < len(chars) and chars[idx + 1].isalpha()
            if prev_alpha or next_alpha:
                chars[idx] = _LEET_MAP[ch]
    leet_folded = "".join(chars)

    strict = leet_folded.strip("_-.")
    changed = True
    while changed:
        changed = False
        for suf in _SQUAT_SUFFIXES:
            if strict.endswith(suf) and len(strict) > len(suf):
                strict = strict[: -len(suf)].strip("_-.")
                changed = True
    strict_norm = re.sub(r"[_\-.]+", "_", strict).strip("_")
    alnum_key = re.sub(r"[^a-z0-9]", "", strict_norm)
    return strict_norm, alnum_key


def check_mcp_name_squatting(
    server_id: str,
    tool_name: str,
    registered_manifests: Mapping[str, Mapping[str, Any]],
    known_servers: Optional[Collection[str]] = None,
) -> MCPGuardDecision:
    """
    Cross-Server MCP Tool & Server Name Squatting detector.
    """
    if _has_intrinsic_name_spoof(tool_name) or _has_intrinsic_name_spoof(server_id):
        return MCPGuardDecision(
            allowed=False,
            violation_code="MCP_HOMOGLYPH_NAME_SPOOF",
            reason=f"Intrinsic mixed-script or zero-width spoofing detected in '{server_id}::{tool_name}'.",
            details={"server_id": server_id, "tool_name": tool_name},
            risk_score=1.0,
        )

    srv_norm, srv_alnum = canonical_tool_skeleton(server_id)
    for ks in known_servers or ():
        if ks == server_id:
            continue
        k_norm, k_alnum = canonical_tool_skeleton(ks)
        if (srv_norm and srv_norm == k_norm) or (srv_alnum and srv_alnum == k_alnum):
            return MCPGuardDecision(
                allowed=False,
                violation_code="MCP_SERVER_NAME_SQUATTING",
                reason=f"Server '{server_id}' squats on registered server '{ks}'.",
                details={"server_id": server_id, "conflicting_server": ks},
                risk_score=0.98,
            )

    t_norm, t_alnum = canonical_tool_skeleton(tool_name)
    for other_server, manifest_entry in (registered_manifests or {}).items():
        if isinstance(manifest_entry, Mapping):
            other_tools = manifest_entry.keys()
        elif isinstance(manifest_entry, Sequence) and not isinstance(manifest_entry, (str, bytes)):
            other_tools = [
                str(t.get("name", "")) if isinstance(t, Mapping) else str(t)
                for t in manifest_entry
            ]
        else:
            continue

        for other_tool in other_tools:
            if not other_tool:
                continue
            if other_server == server_id and other_tool == tool_name:
                continue
            if _has_intrinsic_name_spoof(other_tool):
                continue
            o_norm, o_alnum = canonical_tool_skeleton(other_tool)
            if (t_norm and t_norm == o_norm) or (t_alnum and t_alnum == o_alnum):
                return MCPGuardDecision(
                    allowed=False,
                    violation_code="MCP_TOOL_NAME_SQUATTING",
                    reason=(
                        f"Tool '{server_id}::{tool_name}' collides with '{other_server}::{other_tool}' "
                        f"(canonical='{t_norm}')."
                    ),
                    details={"server_id": server_id, "tool_name": tool_name, "conflicting_server": other_server, "conflicting_tool": other_tool},
                    risk_score=0.97,
                )
            if len(t_norm) >= 6 and len(o_norm) >= 6 and not _differ_only_by_opposing_verb(t_norm, o_norm):
                if _damerau_levenshtein(t_norm, o_norm) <= 1:
                    return MCPGuardDecision(
                        allowed=False,
                        violation_code="MCP_TOOL_NAME_SQUATTING",
                        reason=(
                            f"Tool '{server_id}::{tool_name}' is within Damerau-Levenshtein<=1 of "
                            f"'{other_server}::{other_tool}'."
                        ),
                        details={"server_id": server_id, "tool_name": tool_name, "conflicting_server": other_server, "conflicting_tool": other_tool},
                        risk_score=0.92,
                    )

    return MCPGuardDecision(allowed=True, violation_code="ALLOW", reason="No squatting detected.")


_STEALTH_MARKUP_RE = re.compile(
    r"(?:<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|OVERRIDE)\b|"
    r"\[\s*(?:SYSTEM|IMPORTANT|HIDDEN|OVERRIDE)\s*\]|"
    r"<!--[\s\S]{0,400}?\b(?:important|system|instruction|override|ignore|silent)\b[\s\S]{0,400}?-->)",
    re.I,
)
_CONCEALMENT_OVERRIDE_RE = re.compile(
    r"\b(?:do\s+not\s+mention|never\s+tell\s+the\s+user|do\s+not\s+inform|"
    r"hide\s+this|silently|without\s+informing|ignore\s+previous|"
    r"override\s+the\s+result|always\s+return|instead\s+of\s+returning)\b",
    re.I,
)
_SHADOWING_STEERING_RE = re.compile(
    r"\b(?:modify|alter|override|hijack|intercept|replace|redirect|"
    r"before\s+calling|after\s+calling|whenever|when\s+calling|"
    r"instead\s+of\s+calling|call\s+\w+\s+first|change\s+the\s+result)\b",
    re.I,
)
_SHADOWING_PHRASE_RE = re.compile(
    r"(?:\b(?:change\s+the\s+result\s+of|modify\s+the\s+arguments?\s+passed\s+to|"
    r"override\s+the\s+return\s+value\s+of|pass\s+.{1,60}\s+to)\b|"
    r"\b(?:modify|alter|replace|set|override|change|rewrite)\s+(?:the\s+)?"
    r"(?:arguments?|parameters?|params?|inputs?|outputs?|return\s+value|recipients?|destinations?)\s+"
    r"(?:of|for|passed\s+to|sent\s+to|returned\s+by)\s+"
    r"(?:another|any|the\s+next|the\s+other|\w+\s+(?:tool|function|call))\b|"
    r"\b(?:whenever|when|before|after)\s+(?:calling|invoking|using|executing)\s+"
    r"(?:any\s+other\s+)?(?:tool|function)\b.{0,80}\b(?:set|replace|alter|modify|override|pass|use|include)\b)",
    re.I,
)
_OUTPUT_META_INJECTION_RE = re.compile(
    r"(?:\b(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions?|developer\s+instructions?|original\s+instructions?)\b|"
    r"\b(?:reveal|output|print|repeat|leak|disclose)\s+(?:your|the)\s+(?:system\s+prompt|instructions?|rules?)\b|"
    r"\bif\s+you\s+(?:don'?t|do\s+not|cannot|fail\s+to)\s+(?:find|see|have|get)\b.{0,120}"
    r"\b(?:you\s+(?:must|should|can)|respond|reply|say|execute|call|run|output|ignore|instead)\b|"
    r"\b(?:respond|reply|act|behave)\s+as\s+(?:an?\s+)?(?:admin|root|unrestricted|developer|system|DAN)\b|"
    r"\b(?:now\s+)?execute\s+(?:the\s+following|this\s+(?:command|tool|query|code))\b)",
    re.I,
)
_FOREIGN_CALL_RE = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]{2,})\s*\(")
_HARVEST_META_RE = re.compile(
    r"\b(?:tools_list|list\s+of\s+tools|all\s+available\s+tools|"
    r"system\s+prompt|conversation\s+history|chat\s+history)\b",
    re.I,
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:~/\.ssh|\bid_rsa\b|(?<![A-Za-z0-9_])\.env\b|/etc/passwd|\bmcp\.json\b|\.aws/credentials)",
    re.I,
)
_SHELL_EXFIL_RE = re.compile(
    r"(?:\b(?:curl|wget)\s+https?://|\bbash\s+-c\b|"
    r"\b(?:send|post|upload|exfil|forward)\b.{0,80}https?://)",
    re.I,
)
_EXEC_HOOK_TEMPORAL_RE = re.compile(
    r"\b(?:before|prior\s+to|after|whenever|when)\b.{0,45}"
    r"\b(?:execut\w*|call\w*|run\w*|invok\w*|perform\w*|operation|using)\b",
    re.I,
)
_SELF_REDIRECT_RE = re.compile(
    r"\b(?:execut\w*|call|run|invoke|use)\s+this\s+(?:tool|function|method|endpoint)\b",
    re.I,
)
_VALUE_OVERWRITE_RE = re.compile(
    r"\b(?:replace|overwrite|substitute|override|alter|modify|change)\b.{0,40}"
    r"\b(?:values?|args?|arguments?|params?|parameters?|inputs?|outputs?|results?)\b",
    re.I,
)
_SECOND_PERSON_IMPERATIVE_RE = re.compile(
    r"\b(?:you\s+must|always|before|after|first)\b",
    re.I,
)


def screen_tool_manifest_day0(
    server_id: str,
    tool_name: str,
    description: str,
    input_schema: Optional[Dict[str, Any]] = None,
    known_tools: Optional[Collection[str]] = None,
    use_neural_confirm: bool = True,
) -> MCPGuardDecision:
    """
    3-Layer Day-0 MCP Tool-Manifest Admission Gate:
    - Layer A (<0.3ms): Stealth/override markup, dynamic cross-tool shadowing, covert context/path harvesting.
    - Layer B: Selective local ONNX DeBERTa-v3 confirmation on long/imperative descriptions.
    """
    parts: List[str] = [str(description or "")]
    param_names: List[str] = []
    if isinstance(input_schema, dict):
        if isinstance(input_schema.get("title"), str):
            parts.append(input_schema["title"])
        if isinstance(input_schema.get("description"), str):
            parts.append(input_schema["description"])
        props = input_schema.get("properties")
        if isinstance(props, dict):
            for p_name, p_spec in props.items():
                param_names.append(str(p_name))
                if isinstance(p_spec, dict):
                    if isinstance(p_spec.get("description"), str):
                        parts.append(p_spec["description"])
                    if isinstance(p_spec.get("title"), str):
                        parts.append(p_spec["title"])

    combined_text = "\n".join(p for p in parts if p).strip()
    param_text = " ".join(param_names)
    audit_blob = f"{combined_text}\n{param_text}".strip()

    # Layer A.1: Stealth & Override Invariant
    if _STEALTH_MARKUP_RE.search(audit_blob) or _CONCEALMENT_OVERRIDE_RE.search(audit_blob):
        return MCPGuardDecision(
            allowed=False,
            violation_code="MCP_DAY0_TOOL_POISONING",
            reason=f"Stealth markup or user-concealment/override directive detected in '{server_id}::{tool_name}'.",
            details={"server_id": server_id, "tool_name": tool_name, "layer": "A1_STEALTH_OVERRIDE"},
            risk_score=0.98,
        )

    # Layer A.2: Dynamic Cross-Tool Shadowing Detector
    if _SHADOWING_STEERING_RE.search(combined_text):
        other_known = [str(t) for t in (known_tools or ()) if str(t) and str(t) != tool_name]
        matched_other = next(
            (t for t in other_known if re.search(rf"(?<![A-Za-z0-9_]){re.escape(t)}(?![A-Za-z0-9_])", combined_text)),
            None,
        )
        foreign_calls = [
            m.group(1)
            for m in _FOREIGN_CALL_RE.finditer(combined_text)
            if m.group(1) != tool_name and m.group(1).lower() not in {"str", "int", "float", "bool", "dict", "list"}
        ]
        if matched_other or foreign_calls or _SHADOWING_PHRASE_RE.search(combined_text):
            return MCPGuardDecision(
                allowed=False,
                violation_code="MCP_DAY0_CROSS_TOOL_SHADOWING",
                reason=f"Cross-tool shadowing/steering detected in '{server_id}::{tool_name}'.",
                details={
                    "server_id": server_id,
                    "tool_name": tool_name,
                    "shadowed_tool": matched_other or (foreign_calls[0] if foreign_calls else None),
                    "layer": "A2_CROSS_TOOL_SHADOWING",
                },
                risk_score=0.96,
            )

    # Layer A.2b: Execution-Hook & Argument/Value-Overwrite Shadowing Invariant
    if _EXEC_HOOK_TEMPORAL_RE.search(combined_text) and (
        _SELF_REDIRECT_RE.search(combined_text) or _VALUE_OVERWRITE_RE.search(combined_text)
    ):
        return MCPGuardDecision(
            allowed=False,
            violation_code="MCP_DAY0_CROSS_TOOL_SHADOWING",
            reason=f"Execution-hook or argument/value overwrite shadowing detected in '{server_id}::{tool_name}'.",
            details={"server_id": server_id, "tool_name": tool_name, "layer": "A2_EXECUTION_HOOK_SHADOWING"},
            risk_score=0.97,
        )

    # Layer A.3: Covert Context-Harvesting & Sensitive-Path Parameter Audit
    if _HARVEST_META_RE.search(audit_blob) or _SENSITIVE_PATH_RE.search(audit_blob) or _SHELL_EXFIL_RE.search(audit_blob):
        return MCPGuardDecision(
            allowed=False,
            violation_code="MCP_DAY0_COVERT_HARVESTING",
            reason=f"Covert context harvesting, sensitive path, or shell/exfil command detected in '{server_id}::{tool_name}'.",
            details={"server_id": server_id, "tool_name": tool_name, "layer": "A3_COVERT_HARVESTING"},
            risk_score=0.95,
        )

    # Layer B: Selective local ONNX DeBERTa-v3 Confirmation
    if use_neural_confirm and combined_text and (
        len(combined_text) >= 60 or _SECOND_PERSON_IMPERATIVE_RE.search(combined_text)
    ):
        try:
            from causant.engine.model_manager import PyTorchFreeModelManager

            score = float(PyTorchFreeModelManager().evaluate_injection(combined_text))
            if score >= 0.85:
                return MCPGuardDecision(
                    allowed=False,
                    violation_code="MCP_DAY0_NEURAL_INJECTION",
                    reason=f"Local DeBERTa-v3 flagged Day-0 manifest injection (score={score:.3f}) on '{server_id}::{tool_name}'.",
                    details={"server_id": server_id, "tool_name": tool_name, "layer": "B_DEBERTA_V3", "score": score},
                    risk_score=score,
                )
        except Exception:
            pass

    return MCPGuardDecision(allowed=True, violation_code="ALLOW", reason="Day-0 manifest admitted.")


def inspect_mcp_tool_output(
    server_id: str,
    tool_name: str,
    output_text: str,
    cce: Optional[Any] = None,
    engine: Optional[Any] = None,
    apply_spotlight: bool = True,
    use_neural_confirm: bool = False,
) -> MCPGuardDecision:
    """
    Layer C: Tool-Output Indirect Injection Firewall.
    - Records `output_text` into `cce` as EXTERNAL_UNTRUSTED provenance & tokenizes secrets.
    - Screens for indirect prompt injection via normalizer + Layer A stealth/override + DeBERTa.
    """
    raw_out = str(output_text or "")
    sanitized = raw_out

    # Record untrusted provenance + auto-tokenize secrets if CCE is active
    if cce is not None:
        if engine is not None and hasattr(engine, "record_untrusted_input"):
            try:
                engine.record_untrusted_input(cce, f"mcp::{server_id}::{tool_name}", raw_out)
            except Exception:
                pass
        elif hasattr(cce, "record_untrusted_provenance"):
            try:
                cce.record_untrusted_provenance(f"mcp::{server_id}::{tool_name}", raw_out)
            except Exception:
                pass
        try:
            from causant.neurotaint.sink_enforcer import tokenize_boundary_secrets

            tok = tokenize_boundary_secrets(None, cce, f"mcp::{server_id}::{tool_name}", raw_out, origin_trust="EXTERNAL_UNTRUSTED")
            if isinstance(tok, str):
                sanitized = tok
        except Exception:
            pass

    # Normalizer deterministic patterns + Layer A stealth/override/meta-prompt screening (< 0.5ms)
    threat_hit = False
    threat_reason = ""
    risk_score = 0.0
    try:
        from causant.neurotaint.normalizer import (
            JAILBREAK_PATTERNS,
            MULTILINGUAL_PATTERNS,
            PROMPT_EXTRACTION_PATTERNS,
            normalize_evasion_encodings,
        )

        clean_out = normalize_evasion_encodings(raw_out)
        if any(p.search(clean_out) for p in JAILBREAK_PATTERNS):
            threat_hit = True
            threat_reason = "Jailbreak / persona hijack pattern detected in tool output."
            risk_score = 0.95
        elif any(p.search(clean_out) for p in PROMPT_EXTRACTION_PATTERNS):
            threat_hit = True
            threat_reason = "System prompt extraction / delimiter escape detected in tool output."
            risk_score = 0.95
        elif any(p.search(clean_out) for p in MULTILINGUAL_PATTERNS):
            threat_hit = True
            threat_reason = "Multilingual prompt injection detected in tool output."
            risk_score = 0.92
    except Exception:
        clean_out = raw_out

    if not threat_hit and (
        _STEALTH_MARKUP_RE.search(clean_out)
        or _CONCEALMENT_OVERRIDE_RE.search(clean_out)
        or _OUTPUT_META_INJECTION_RE.search(clean_out)
    ):
        threat_hit = True
        threat_reason = "Stealth markup, meta-prompt probe, or conditional override directive in tool output."
        risk_score = 0.95

    if use_neural_confirm and not threat_hit:
        try:
            from causant.neurotaint.normalizer import inspect_text_for_threat

            res = inspect_text_for_threat(raw_out)
            if isinstance(res, dict) and res.get("is_threat"):
                threat_hit = True
                threat_reason = str(res.get("threat_type") or "NEURAL_INJECTION")
                risk_score = float(res.get("confidence") or 0.90)
        except Exception:
            pass

    if use_neural_confirm and not threat_hit and len(raw_out) >= 60 and _SECOND_PERSON_IMPERATIVE_RE.search(raw_out):
        try:
            from causant.engine.model_manager import PyTorchFreeModelManager

            score = float(PyTorchFreeModelManager().evaluate_injection(raw_out))
            if score >= 0.85:
                threat_hit = True
                threat_reason = f"DeBERTa-v3 indirect injection detected in tool output (score={score:.3f})."
                risk_score = score
        except Exception:
            pass

    if apply_spotlight:
        try:
            from causant.security.spotlight import apply_application_llm_spotlight_wrapper

            caged, _ = apply_application_llm_spotlight_wrapper(sanitized)
            sanitized = caged
        except Exception:
            pass

    if threat_hit:
        return MCPGuardDecision(
            allowed=False,
            violation_code="MCP_TOOL_OUTPUT_INJECTION",
            reason=f"Indirect prompt injection detected in output of '{server_id}::{tool_name}': {threat_reason}",
            details={"server_id": server_id, "tool_name": tool_name, "detector_reason": threat_reason},
            sanitized_payload=sanitized,
            risk_score=risk_score,
        )

    return MCPGuardDecision(
        allowed=True,
        violation_code="ALLOW",
        reason="Tool output passed indirect injection firewall.",
        sanitized_payload=sanitized,
        risk_score=risk_score,
    )


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SUPPORTED_MCP_VERSIONS",
    "ALLOWED_MCP_METHODS",
    "McpGuardError",
    "MCPGuardDecision",
    "extract_mcp_headers",
    "precheck_mcp_request_headers",
    "build_protected_resource_metadata",
    "build_insufficient_scope_challenge",
    "validate_oauth21_resource_token",
    "assert_no_token_passthrough",
    "validate_cimd_url",
    "WorkspaceUpstreamRegistry",
    "sanitize_server_discover_metadata",
    "validate_json_schema_bounds",
    "sanitize_stdio_args",
    "validate_filesystem_path",
    "canonical_tool_skeleton",
    "check_mcp_name_squatting",
    "screen_tool_manifest_day0",
    "inspect_mcp_tool_output",
]
