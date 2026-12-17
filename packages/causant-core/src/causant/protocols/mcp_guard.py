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
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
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


def validate_cimd_url(
    url_str: str,
    *,
    allowlist_hosts: Optional[Iterable[str]] = None,
    allow_http_loopback: bool = False,
) -> str:
    """
    SSRF validator for CIMD (Client ID Metadata Document) & dynamic upstream MCP URLs.
    Blocks private, loopback, link-local, and cloud-metadata IPs unless explicitly allowlisted.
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


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SUPPORTED_MCP_VERSIONS",
    "ALLOWED_MCP_METHODS",
    "McpGuardError",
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
]
