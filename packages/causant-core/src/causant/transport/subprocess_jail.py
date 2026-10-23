# packages/causant-core/src/causant/transport/subprocess_jail.py
"""
Causant Runtime Containment & Hardened Subprocess Jail
======================================================
Defeating CVE-2026-10591, DuneSlide, and Uninstrumented Subprocess RCE:
- Guard A: Immutable Trust-Boundary & Config Write-Lock (PROTECTED_CONTROL_PLANE_ARTIFACTS)
- Guard B: Native CPython Runtime Audit Hook (sys.addaudithook)
"""

from __future__ import annotations

import contextvars
import fnmatch
import logging
import os
import re
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from causant.state.dcpg_store import CausantContextEnvelope, CausantSecurityException, DCPGStore

logger = logging.getLogger("causant.transport.jail")

# ============================================================================
# CONTEXTVARS: TRACE ENVELOPE PROPAGATION ACROSS CALL STACKS
# ============================================================================
_current_cce_var: contextvars.ContextVar[Optional[CausantContextEnvelope]] = contextvars.ContextVar(
    "causant_current_cce", default=None
)


def set_current_cce(cce: Optional[CausantContextEnvelope]) -> None:
    """Sets active trace CCE in current execution context."""
    _current_cce_var.set(cce)


def get_current_cce() -> Optional[CausantContextEnvelope]:
    """Retrieves active trace CCE from current execution context."""
    return _current_cce_var.get()


# ============================================================================
# GUARD A: IMMUTABLE TRUST-BOUNDARY & CONFIG WRITE-LOCK
# ============================================================================
PROTECTED_CONTROL_PLANE_ARTIFACTS: Dict[str, List[str]] = {
    "file_patterns": [
        "*.mcp.json",
        "claude_desktop_config.json",
        "causant.yaml",
        ".env*",
        ".cursor/*",
        ".claude/*",
        "*SKILL.md",
        "*.onnx",
        "~/.ssh/*",
        "~/.aws/*",
    ],
    "db_tables": [
        "smcp_tool_manifests",
        "workspace_policies",
        "agent_system_prompts"
    ]
}

# ============================================================================
# INFRASTRUCTURE ALLOWLIST FOR TAINTED CONTEXTS (LLMs, Telemetry & Upstreams)
# ============================================================================
ALLOWED_INFRASTRUCTURE_ENDPOINTS: Set[str] = {
    "127.0.0.1",
    "localhost",
    "::1",
    "0.0.0.0",
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "*.supabase.co",
    "*.supabase.in",
    "*.supabase.net",
}


def is_allowed_infrastructure_endpoint(host: str) -> bool:
    """
    Checks if a network host is an authorized LLM, MCP, or Telemetry endpoint.
    Permits loopback, major AI APIs, Supabase, and hosts in CONTROL_PLANE_URL / VERIFIED_UPSTREAM_ROUTES.
    """
    if not host:
        return True

    h = str(host).strip().lower()

    # 1. Direct or wildcard match in ALLOWED_INFRASTRUCTURE_ENDPOINTS
    for pattern in ALLOWED_INFRASTRUCTURE_ENDPOINTS:
        pat = pattern.lower()
        if pat.startswith("*."):
            suffix = pat[1:]  # e.g., '.supabase.co'
            if h.endswith(suffix) or h == pat[2:]:
                return True
        elif h == pat:
            return True

    # 2. Check CONTROL_PLANE_URL
    cp_url = os.getenv("CONTROL_PLANE_URL", "").strip().lower()
    if cp_url:
        clean_cp = cp_url.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        if clean_cp and (h == clean_cp or h.endswith(f".{clean_cp}")):
            return True

    # 3. Check VERIFIED_UPSTREAM_ROUTES
    verified_routes = os.getenv("VERIFIED_UPSTREAM_ROUTES", "").strip().lower()
    if verified_routes:
        for route in verified_routes.split(","):
            r_clean = route.strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
            if r_clean and (h == r_clean or h.endswith(f".{r_clean}")):
                return True

    return False


def is_protected_artifact(target_path_or_query: str) -> Tuple[bool, str]:
    """
    Evaluates whether a target file path or SQL query targets a protected control plane artifact.
    Returns (is_protected, matched_reason).
    """
    clean_target = str(target_path_or_query).strip()
    norm_path = clean_target.replace("\\", "/")
    expanded_path = os.path.expanduser(clean_target).replace("\\", "/")
    basename = os.path.basename(norm_path)

    # 1. File Patterns Check
    for pattern in PROTECTED_CONTROL_PLANE_ARTIFACTS["file_patterns"]:
        pat_clean = pattern.replace("\\", "/")
        expanded_pat = os.path.expanduser(pattern).replace("\\", "/")

        if (
            fnmatch.fnmatch(basename, pat_clean)
            or fnmatch.fnmatch(norm_path, pat_clean)
            or fnmatch.fnmatch(expanded_path, expanded_pat)
            or (pattern.startswith("*") and basename.endswith(pattern[1:]))
            or (pattern.startswith("~") and expanded_path.startswith(expanded_pat.rstrip("*")))
            or any(part in norm_path for part in [".cursor/", ".claude/", "/.ssh/", "/.aws/"])
        ):
            return True, f"Matches protected file pattern '{pattern}'"

    # 2. SQL Table Modification Check
    sql_write_keywords = re.compile(
        r"(?i)\b(insert\s+into|update|delete\s+from|drop\s+table|alter\s+table|truncate|create\s+table|replace\s+into)\b"
    )
    if sql_write_keywords.search(clean_target):
        for table in PROTECTED_CONTROL_PLANE_ARTIFACTS["db_tables"]:
            table_pat = re.compile(rf"(?i)\b{table}\b")
            if table_pat.search(clean_target):
                return True, f"Modifies protected control plane table '{table}'"

    return False, ""


def enforce_control_plane_write_lock(operation_type: str, target_path_or_query: str) -> None:
    """
    Hard runtime check: No agent session (even when CLEAN or ADMIN) is permitted
    to modify a Control-Plane Artifact at runtime.
    Raises CausantSecurityException("CONTROL_PLANE_WRITE_LOCK_VIOLATION").
    """
    is_protected, reason = is_protected_artifact(target_path_or_query)
    if is_protected:
        op = str(operation_type).lower()
        write_indicators = [
            "write", "open_w", "open", "update", "delete", "drop", "alter",
            "modify", "truncate", "create", "replace", "edit", "save", "patch",
            "append", "sql", "overwrite", "remove"
        ]
        is_write_op = any(w in op for w in write_indicators) or op in ("w", "w+", "a", "a+", "wb", "ab", "x", "r+")
        if "Modifies protected control plane table" in reason or is_write_op:
            raise CausantSecurityException(
                f"CPYTHON_AUDIT_JAIL_VIOLATION: CONTROL_PLANE_WRITE_LOCK_VIOLATION: Modification of protected control plane artifact '{target_path_or_query}' forbidden ({reason}).",
                violation_code="CONTROL_PLANE_WRITE_LOCK_VIOLATION",
                details={"target": target_path_or_query, "operation": operation_type, "reason": reason}
            )


# ============================================================================
# GUARD B: CPYTHON RUNTIME AUDIT HOOK (sys.addaudithook)
# ============================================================================
_CPYTHON_JAIL_INSTALLED = False
_JAIL_LOCK = threading.Lock()


def install_cpython_audit_jail(dcpg_store: Optional[DCPGStore] = None) -> None:
    """
    Installs CPython runtime audit hook (sys.addaudithook).
    Synchronously monitors:
    - Subprocess / Shell Execution: 'os.system', 'subprocess.Popen', 'os.exec', 'os.spawn'
    - File Operations: 'open' (write-lock and credential read blocking)
    - Sockets: 'socket.connect' (external network blocking)
    Raises CausantSecurityException in <0.01ms if context is tainted or violates write-lock.
    """
    global _CPYTHON_JAIL_INSTALLED
    with _JAIL_LOCK:
        if _CPYTHON_JAIL_INSTALLED:
            return

        def _causant_audit_hook(event: str, args: tuple) -> None:
            cce = get_current_cce()
            is_tainted = bool(cce and cce.is_tainted)

            # 1. File Access Interception
            if event == "open":
                if args and len(args) >= 1:
                    raw_path = str(args[0])
                    mode = str(args[1]) if len(args) > 1 else "r"
                    is_write = any(m in mode for m in ["w", "a", "+", "x"])

                    # Always enforce Control Plane Write-Lock
                    if is_write:
                        enforce_control_plane_write_lock(mode, raw_path)

                    # Tainted credential read block
                    if is_tainted and not is_write:
                        norm_p = raw_path.lower().replace("\\", "/")
                        if any(k in norm_p for k in [".ssh", ".aws", "shadow", "id_rsa", "id_ed25519"]):
                            raise CausantSecurityException(
                                f"CPYTHON_AUDIT_JAIL_VIOLATION: Tainted execution context attempted to read credentials: {raw_path}",
                                violation_code="CPYTHON_AUDIT_JAIL_VIOLATION",
                                details={"event": event, "path": raw_path}
                            )

            # 2. Subprocess & Command Execution Interception
            elif event in ("os.system", "subprocess.Popen", "os.exec", "os.spawn", "os.posix_spawn"):
                if is_tainted:
                    cmd_preview = str(args[:2]) if args else "unknown"
                    raise CausantSecurityException(
                        f"CPYTHON_AUDIT_JAIL_VIOLATION: Subprocess execution blocked in tainted context: {event} ({cmd_preview})",
                        violation_code="CPYTHON_AUDIT_JAIL_VIOLATION",
                        details={"event": event, "args": cmd_preview}
                    )

            # 3. External Network Socket Connection Interception
            elif event == "socket.connect":
                if is_tainted and args and len(args) >= 2:
                    addr = args[1]
                    host = addr[0] if isinstance(addr, tuple) and len(addr) > 0 else str(addr)
                    if not is_allowed_infrastructure_endpoint(host):
                        raise CausantSecurityException(
                            f"CPYTHON_AUDIT_JAIL_VIOLATION: External network connection blocked in tainted context: {host}",
                            violation_code="CPYTHON_AUDIT_JAIL_VIOLATION",
                            details={"event": event, "host": host}
                        )

        sys.addaudithook(_causant_audit_hook)
        _CPYTHON_JAIL_INSTALLED = True
        logger.info("[Causant Jail] CPython Runtime Audit Hook successfully installed.")
