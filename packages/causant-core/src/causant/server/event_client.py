"""
Unified Non-Blocking Control-Plane Event Shipper with Guaranteed Exit Flush.
Streams metadata-only events to `causant serve` (`POST {control_plane_url}/api/events`)
using a single daemon worker thread + bounded queue and `atexit` flush so short-lived
scripts never drop final `DENY` events.
"""

from __future__ import annotations

import atexit
import json
import os
import queue
import threading
import time
import urllib.request
from typing import Any, Dict, Optional

_ACTIVE_CONTROL_PLANE_URL: Optional[str] = None
_EVENT_QUEUE: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue(maxsize=2048)
_WORKER_LOCK = threading.Lock()
_WORKER_THREAD: Optional[threading.Thread] = None
_SHUTTING_DOWN = False


def set_active_control_plane_url(url: Optional[str]) -> None:
    """Sets or clears the active `causant serve` base URL for all guards & auto-instrumentation."""
    global _ACTIVE_CONTROL_PLANE_URL
    cleaned = (url or "").strip().rstrip("/")
    _ACTIVE_CONTROL_PLANE_URL = cleaned or None


def get_active_control_plane_url() -> Optional[str]:
    return _ACTIVE_CONTROL_PLANE_URL or (os.getenv("CAUSANT_SERVER_URL") or "").strip().rstrip("/") or None


def _normalize_disposition(raw: Any) -> str:
    s = str(raw or "ALLOW").strip().upper()
    if s in ("BLOCK", "BLOCKED", "DENY", "DENIED", "REJECT", "REJECTED"):
        return "DENY"
    if s in ("HITL", "HITL_PENDING", "REQUIRE_APPROVAL", "ASK"):
        return "ASK"
    if s in ("MODIFY", "MASK", "REDACT"):
        return "MODIFY"
    return "ALLOW"


def _post_event(base_url: str, payload: Dict[str, Any], timeout: float = 1.5) -> None:
    data = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/events",
        data=data,
        headers={
            "Content-Type": "application/json",
            "Connection": "close",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout):
        pass


def _worker_loop() -> None:
    while True:
        try:
            item = _EVENT_QUEUE.get(timeout=0.5)
        except queue.Empty:
            if _SHUTTING_DOWN:
                return
            continue
        if item is None:
            _EVENT_QUEUE.task_done()
            return
        try:
            base = item.pop("_cp_url", None) or get_active_control_plane_url()
            if base:
                _post_event(base, item)
        except Exception:
            pass
        finally:
            _EVENT_QUEUE.task_done()


def _ensure_worker() -> None:
    global _WORKER_THREAD
    with _WORKER_LOCK:
        if _WORKER_THREAD is None or not _WORKER_THREAD.is_alive():
            _WORKER_THREAD = threading.Thread(
                target=_worker_loop, name="causant-event-shipper", daemon=True
            )
            _WORKER_THREAD.start()


def emit_control_plane_event(event: Dict[str, Any], *, control_plane_url: Optional[str] = None) -> bool:
    """
    Non-blockingly enqueues a metadata-only event for delivery to `causant serve`.
    Returns True if enqueued, False if no control_plane_url is configured or queue is full.
    """
    base = (control_plane_url or "").strip().rstrip("/") or get_active_control_plane_url()
    if not base:
        return False

    payload: Dict[str, Any] = {
        "_cp_url": base,
        "timestamp": float(event.get("timestamp") or time.time()),
        "trace_id": str(event.get("trace_id") or ""),
        "agent_id": str(event.get("agent_id") or "causant_guard"),
        "tool_name": str(event.get("tool_name") or "security_check"),
        "category": str(event.get("category") or "SECURITY").upper(),
        "disposition": _normalize_disposition(event.get("disposition") or event.get("action") or "DENY"),
        "violation_code": event.get("violation_code"),
        "asi_codes": list(event.get("asi_codes") or event.get("owasp_asi_codes") or ()),
        "latency_ms": float(event.get("latency_ms") or 0.0),
        "principal_id": str(event.get("principal_id") or "default_user"),
        "principal_roles": list(event.get("principal_roles") or ()),
        "delegation_chain": list(event.get("delegation_chain") or ()),
        "session_taint": str(event.get("session_taint") or "CLEAN").upper(),
        "target_resource": str(event.get("target_resource") or ""),
        "observed_keys": sorted({str(k) for k in (event.get("observed_keys") or ()) if k}),
        "reason": str(event.get("reason") or ""),
    }

    _ensure_worker()
    try:
        _EVENT_QUEUE.put_nowait(payload)
        return True
    except queue.Full:
        return False


def flush_control_plane_events(timeout: float = 2.0) -> None:
    """Drains queued events cleanly before short-lived Python scripts exit."""
    global _SHUTTING_DOWN
    if _WORKER_THREAD is None or not _WORKER_THREAD.is_alive():
        return
    deadline = time.time() + max(0.1, float(timeout))
    while not _EVENT_QUEUE.empty() and time.time() < deadline:
        time.sleep(0.02)
    _SHUTTING_DOWN = True
    try:
        _EVENT_QUEUE.put_nowait(None)
    except queue.Full:
        pass
    remaining = max(0.05, deadline - time.time())
    _WORKER_THREAD.join(timeout=remaining)
    _SHUTTING_DOWN = False


atexit.register(flush_control_plane_events)

__all__ = [
    "emit_control_plane_event",
    "flush_control_plane_events",
    "get_active_control_plane_url",
    "set_active_control_plane_url",
]
