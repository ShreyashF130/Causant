"""
Pluggable Multi-Pod StateBackend & Transitive Kill-Switch (ASI10) for Causant.

Provides:
- StateBackend Protocol (`get`, `set`, `delete`, `sadd`, `smembers`, `scan_prefix`, `clear`)
- InMemoryStateBackend: Thread-safe bounded TTL store for local dev / pytest
- RedisStateBackend: Production multi-pod backend with TTLs & atomic Lua tree revocation
- Transitive Sub-Agent Revocation (`register_trace_lineage`, `revoke_trace_tree`, `is_trace_revoked`)
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from typing import Any, Dict, List, Optional, Protocol, Set, Tuple, runtime_checkable

logger = logging.getLogger("causant.state.backend")

TRACE_REVOKED_KILL_SWITCH = "TRACE_REVOKED_KILL_SWITCH"

_REVOKE_TREE_LUA = """
-- KEYS[1]: key prefix (e.g. "causant:")
-- ARGV[1]: root_trace_id
-- ARGV[2]: revocation_json
-- ARGV[3]: ttl_seconds (int string)
local prefix = KEYS[1]
local root = ARGV[1]
local payload = ARGV[2]
local ttl = tonumber(ARGV[3]) or 86400

local queue = {root}
local visited = {}
local revoked = {}

while #queue > 0 do
    local curr = table.remove(queue, 1)
    if not visited[curr] then
        visited[curr] = true
        table.insert(revoked, curr)
        redis.call("SET", prefix .. "revoked:" .. curr, payload, "EX", ttl)
        local children = redis.call("SMEMBERS", prefix .. "trace_children:" .. curr)
        for _, child in ipairs(children) do
            if not visited[child] then
                table.insert(queue, child)
            end
        end
    end
end
return revoked
"""


_CONSUME_COUNTER_CAP_LUA = """
-- KEYS[1]: counter key (with prefix already applied)
-- ARGV[1]: limit (int string; <= 0 means unlimited)
-- ARGV[2]: ttl_seconds (int string)
local key = KEYS[1]
local limit = tonumber(ARGV[1]) or 0
local ttl = tonumber(ARGV[2]) or 300
local current = tonumber(redis.call("GET", key) or "0") or 0
if limit > 0 and current >= limit then
    return {0, current}
end
local next_val = redis.call("INCR", key)
if ttl > 0 then
    redis.call("EXPIRE", key, ttl)
end
return {1, next_val}
"""


_CONSUME_SPEND_CAP_LUA = """
-- KEYS[1]: spend counter key (integer cents, with prefix already applied)
-- ARGV[1]: amount_cents (int string)
-- ARGV[2]: limit_cents (int string; <= 0 means unlimited)
-- ARGV[3]: ttl_seconds (int string)
local key = KEYS[1]
local amount = tonumber(ARGV[1]) or 0
local limit = tonumber(ARGV[2]) or 0
local ttl = tonumber(ARGV[3]) or 3600
local current = tonumber(redis.call("GET", key) or "0") or 0
if amount <= 0 then
    return {1, current}
end
if limit > 0 and (current + amount) > limit then
    return {0, current}
end
local next_val = redis.call("INCRBY", key, amount)
if ttl > 0 then
    redis.call("EXPIRE", key, ttl)
end
return {1, next_val}
"""


@runtime_checkable
class StateBackend(Protocol):
    """Protocol for pluggable single-pod or multi-pod state storage."""

    def get(self, key: str) -> Optional[Any]:
        ...

    def set(self, key: str, value: Any, ttl_seconds: Optional[float] = None) -> None:
        ...

    def delete(self, key: str) -> bool:
        ...

    def sadd(self, key: str, *members: str, ttl_seconds: Optional[float] = None) -> int:
        ...

    def smembers(self, key: str) -> Set[str]:
        ...

    def scan_prefix(self, prefix: str) -> Dict[str, Any]:
        ...

    def clear(self, prefix: Optional[str] = None) -> None:
        ...

    def consume_counter_cap(
        self, key: str, limit: int, ttl_seconds: Optional[float] = None
    ) -> Tuple[bool, int]:
        ...

    def consume_spend_cap(
        self, key: str, amount_cents: int, limit_cents: int, ttl_seconds: Optional[float] = None
    ) -> Tuple[bool, int]:
        ...


class InMemoryStateBackend:
    """Thread-safe bounded in-memory StateBackend supporting TTLs and atomic set ops."""

    def __init__(self, max_keys: int = 50000):
        self.max_keys = max(64, int(max_keys))
        self._lock = threading.RLock()
        # key -> (value, expires_at_or_None)
        self._kv: Dict[str, Tuple[Any, Optional[float]]] = {}
        # key -> (set_of_strings, expires_at_or_None)
        self._sets: Dict[str, Tuple[Set[str], Optional[float]]] = {}
        self._access_order: Dict[str, float] = {}

    def _evict_if_needed(self, now: float) -> None:
        expired_kv = [k for k, (_, exp) in self._kv.items() if exp is not None and now >= exp]
        for k in expired_kv:
            self._kv.pop(k, None)
            self._access_order.pop(k, None)
        expired_sets = [k for k, (_, exp) in self._sets.items() if exp is not None and now >= exp]
        for k in expired_sets:
            self._sets.pop(k, None)
            self._access_order.pop(k, None)

        total = len(self._kv) + len(self._sets)
        if total >= self.max_keys:
            drop_n = max(1, int(self.max_keys * 0.2))
            oldest = sorted(self._access_order.items(), key=lambda x: x[1])[:drop_n]
            for k, _ in oldest:
                self._kv.pop(k, None)
                self._sets.pop(k, None)
                self._access_order.pop(k, None)

    def get(self, key: str) -> Optional[Any]:
        now = time.time()
        with self._lock:
            entry = self._kv.get(key)
            if entry is None:
                return None
            val, exp = entry
            if exp is not None and now >= exp:
                self._kv.pop(key, None)
                self._access_order.pop(key, None)
                return None
            self._access_order[key] = now
            return val

    def set(self, key: str, value: Any, ttl_seconds: Optional[float] = None) -> None:
        now = time.time()
        exp = (now + float(ttl_seconds)) if (ttl_seconds is not None and ttl_seconds > 0) else (now if ttl_seconds is not None and ttl_seconds <= 0 else None)
        with self._lock:
            self._evict_if_needed(now)
            self._kv[key] = (value, exp)
            self._access_order[key] = now

    def delete(self, key: str) -> bool:
        with self._lock:
            existed = (key in self._kv) or (key in self._sets)
            self._kv.pop(key, None)
            self._sets.pop(key, None)
            self._access_order.pop(key, None)
            return existed

    def sadd(self, key: str, *members: str, ttl_seconds: Optional[float] = None) -> int:
        now = time.time()
        exp = (now + float(ttl_seconds)) if (ttl_seconds is not None and ttl_seconds > 0) else None
        with self._lock:
            self._evict_if_needed(now)
            existing = self._sets.get(key)
            if existing is not None:
                s, old_exp = existing
                if old_exp is not None and now >= old_exp:
                    s = set()
            else:
                s = set()
            before = len(s)
            for m in members:
                s.add(str(m))
            self._sets[key] = (s, exp if exp is not None else (existing[1] if existing else None))
            self._access_order[key] = now
            return len(s) - before

    def smembers(self, key: str) -> Set[str]:
        now = time.time()
        with self._lock:
            existing = self._sets.get(key)
            if existing is None:
                return set()
            s, exp = existing
            if exp is not None and now >= exp:
                self._sets.pop(key, None)
                self._access_order.pop(key, None)
                return set()
            return set(s)

    def scan_prefix(self, prefix: str) -> Dict[str, Any]:
        now = time.time()
        out: Dict[str, Any] = {}
        with self._lock:
            for k in list(self._kv.keys()):
                if k.startswith(prefix):
                    val = self.get(k)
                    if val is not None:
                        out[k] = val
            for k in list(self._sets.keys()):
                if k.startswith(prefix):
                    members = self.smembers(k)
                    if members:
                        out[k] = members
        return out

    def clear(self, prefix: Optional[str] = None) -> None:
        with self._lock:
            if not prefix:
                self._kv.clear()
                self._sets.clear()
                self._access_order.clear()
                return
            for k in [k for k in self._kv if k.startswith(prefix)]:
                self._kv.pop(k, None)
                self._access_order.pop(k, None)
            for k in [k for k in self._sets if k.startswith(prefix)]:
                self._sets.pop(k, None)
                self._access_order.pop(k, None)

    def consume_counter_cap(
        self, key: str, limit: int, ttl_seconds: Optional[float] = None
    ) -> Tuple[bool, int]:
        """Thread-safe atomic check-and-increment against `limit`."""
        now = time.time()
        ttl = float(ttl_seconds) if ttl_seconds is not None else 300.0
        exp = (now + ttl) if ttl > 0 else None
        cap = int(limit)
        with self._lock:
            entry = self._kv.get(key)
            current = 0
            if entry is not None:
                val, old_exp = entry
                if old_exp is not None and now >= old_exp:
                    self._kv.pop(key, None)
                    self._access_order.pop(key, None)
                else:
                    try:
                        current = int(val)
                    except (TypeError, ValueError):
                        current = 0
            if cap > 0 and current >= cap:
                return False, current
            next_val = current + 1
            self._evict_if_needed(now)
            self._kv[key] = (next_val, exp)
            self._access_order[key] = now
            return True, next_val

    def consume_spend_cap(
        self, key: str, amount_cents: int, limit_cents: int, ttl_seconds: Optional[float] = None
    ) -> Tuple[bool, int]:
        """Thread-safe atomic check-and-increment in integer cents against `limit_cents`."""
        now = time.time()
        ttl = float(ttl_seconds) if ttl_seconds is not None else 3600.0
        exp = (now + ttl) if ttl > 0 else None
        amt = int(amount_cents)
        cap = int(limit_cents)
        with self._lock:
            entry = self._kv.get(key)
            current = 0
            if entry is not None:
                val, old_exp = entry
                if old_exp is not None and now >= old_exp:
                    self._kv.pop(key, None)
                    self._access_order.pop(key, None)
                else:
                    try:
                        current = int(val)
                    except (TypeError, ValueError):
                        current = 0
            if amt <= 0:
                return True, current
            if cap > 0 and (current + amt) > cap:
                return False, current
            next_val = current + amt
            self._evict_if_needed(now)
            self._kv[key] = (next_val, exp)
            self._access_order[key] = now
            return True, next_val

    def revoke_trace_tree_atomic(
        self, root_trace_id: str, payload: Dict[str, Any], ttl_seconds: float = 86400.0
    ) -> List[str]:
        now = time.time()
        exp = now + max(1.0, float(ttl_seconds))
        with self._lock:
            queue = [root_trace_id]
            visited: Set[str] = set()
            revoked: List[str] = []
            while queue:
                curr = queue.pop(0)
                if curr in visited:
                    continue
                visited.add(curr)
                revoked.append(curr)
                self._kv[f"revoked:{curr}"] = (dict(payload), exp)
                self._access_order[f"revoked:{curr}"] = now
                children_entry = self._sets.get(f"trace_children:{curr}")
                if children_entry:
                    children, c_exp = children_entry
                    if c_exp is None or now < c_exp:
                        for ch in children:
                            if ch not in visited:
                                queue.append(ch)
            return revoked


class RedisStateBackend:
    """Production multi-pod Redis StateBackend with TTLs and atomic Lua tree revocation."""

    def __init__(
        self,
        redis_url: Optional[str] = None,
        client: Optional[Any] = None,
        key_prefix: str = "causant:",
        default_ttl_seconds: float = 86400.0,
    ):
        self.key_prefix = key_prefix
        self.default_ttl_seconds = float(default_ttl_seconds)
        if client is not None:
            self._client = client
        else:
            import redis
            url = redis_url or os.getenv("CAUSANT_REDIS_URL") or os.getenv("REDIS_URL") or "redis://127.0.0.1:6379/0"
            self._client = redis.Redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=0.3,
                socket_timeout=0.5,
                retry_on_timeout=False,
            )
        self._lua_revoke = None
        self._lua_consume_cap = None
        self._lua_consume_spend = None
        try:
            if hasattr(self._client, "register_script"):
                self._lua_revoke = self._client.register_script(_REVOKE_TREE_LUA)
                self._lua_consume_cap = self._client.register_script(_CONSUME_COUNTER_CAP_LUA)
                self._lua_consume_spend = self._client.register_script(_CONSUME_SPEND_CAP_LUA)
        except Exception:
            self._lua_revoke = None
            self._lua_consume_cap = None
            self._lua_consume_spend = None

    def _k(self, key: str) -> str:
        return f"{self.key_prefix}{key}"

    @staticmethod
    def _serialize(val: Any) -> str:
        return json.dumps(val, default=str)

    @staticmethod
    def _deserialize(raw: Any) -> Any:
        if raw is None:
            return None
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", errors="replace")
        if isinstance(raw, str):
            try:
                return json.loads(raw)
            except Exception:
                return raw
        return raw

    def get(self, key: str) -> Optional[Any]:
        raw = self._client.get(self._k(key))
        return self._deserialize(raw)

    def set(self, key: str, value: Any, ttl_seconds: Optional[float] = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        serialized = self._serialize(value)
        if ttl and ttl > 0:
            self._client.set(self._k(key), serialized, ex=max(1, int(ttl)))
        else:
            self._client.set(self._k(key), serialized)

    def delete(self, key: str) -> bool:
        return bool(self._client.delete(self._k(key)))

    def sadd(self, key: str, *members: str, ttl_seconds: Optional[float] = None) -> int:
        if not members:
            return 0
        full_k = self._k(key)
        added = int(self._client.sadd(full_k, *[str(m) for m in members]) or 0)
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        if ttl and ttl > 0:
            self._client.expire(full_k, max(1, int(ttl)))
        return added

    def smembers(self, key: str) -> Set[str]:
        raw = self._client.smembers(self._k(key)) or set()
        out: Set[str] = set()
        for item in raw:
            if isinstance(item, (bytes, bytearray)):
                out.add(item.decode("utf-8", errors="replace"))
            else:
                out.add(str(item))
        return out

    def scan_prefix(self, prefix: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        full_prefix = self._k(prefix)
        keys_iter = self._client.scan_iter(match=f"{full_prefix}*") if hasattr(self._client, "scan_iter") else self._client.keys(f"{full_prefix}*")
        for full_k in keys_iter:
            if isinstance(full_k, (bytes, bytearray)):
                full_k = full_k.decode("utf-8", errors="replace")
            short_k = full_k[len(self.key_prefix):] if full_k.startswith(self.key_prefix) else full_k
            val = self.get(short_k)
            if val is not None:
                out[short_k] = val
        return out

    def clear(self, prefix: Optional[str] = None) -> None:
        pattern = f"{self._k(prefix or '')}*"
        keys = list(self._client.scan_iter(match=pattern) if hasattr(self._client, "scan_iter") else self._client.keys(pattern))
        if keys:
            self._client.delete(*keys)

    def consume_counter_cap(
        self, key: str, limit: int, ttl_seconds: Optional[float] = None
    ) -> Tuple[bool, int]:
        """Atomically checks and increments a counter against `limit` via Lua EVAL."""
        full_k = self._k(key)
        cap = int(limit)
        ttl_i = max(1, int(ttl_seconds)) if (ttl_seconds is not None and ttl_seconds > 0) else 300
        if self._lua_consume_cap is not None:
            res = self._lua_consume_cap(keys=[full_k], args=[str(cap), str(ttl_i)])
            if isinstance(res, (list, tuple)) and len(res) >= 2:
                return bool(int(res[0])), int(res[1])
        # Fallback for minimal Redis clients without Lua EVAL support
        raw = self._client.get(full_k)
        try:
            current = int(raw) if raw is not None else 0
        except (TypeError, ValueError):
            current = 0
        if cap > 0 and current >= cap:
            return False, current
        if hasattr(self._client, "incr"):
            next_val = int(self._client.incr(full_k))
            if ttl_i > 0:
                self._client.expire(full_k, ttl_i)
        else:
            next_val = current + 1
            self._client.set(full_k, str(next_val), ex=ttl_i)
        return True, next_val

    def consume_spend_cap(
        self, key: str, amount_cents: int, limit_cents: int, ttl_seconds: Optional[float] = None
    ) -> Tuple[bool, int]:
        """Atomically checks and increments spend in integer cents via Redis Lua EVAL."""
        full_k = self._k(key)
        amt = int(amount_cents)
        cap = int(limit_cents)
        ttl_i = max(1, int(ttl_seconds)) if (ttl_seconds is not None and ttl_seconds > 0) else 3600
        if self._lua_consume_spend is not None:
            res = self._lua_consume_spend(keys=[full_k], args=[str(amt), str(cap), str(ttl_i)])
            if isinstance(res, (list, tuple)) and len(res) >= 2:
                return bool(int(res[0])), int(res[1])
        # Fallback for minimal Redis clients without Lua EVAL support
        raw = self._client.get(full_k)
        try:
            current = int(raw) if raw is not None else 0
        except (TypeError, ValueError):
            current = 0
        if amt <= 0:
            return True, current
        if cap > 0 and (current + amt) > cap:
            return False, current
        if hasattr(self._client, "incrby"):
            next_val = int(self._client.incrby(full_k, amt))
            if ttl_i > 0:
                self._client.expire(full_k, ttl_i)
        else:
            next_val = current + amt
            self._client.set(full_k, str(next_val), ex=ttl_i)
        return True, next_val

    def revoke_trace_tree_atomic(
        self, root_trace_id: str, payload: Dict[str, Any], ttl_seconds: float = 86400.0
    ) -> List[str]:
        serialized = self._serialize(payload)
        if self._lua_revoke is not None:
            try:
                res = self._lua_revoke(
                    keys=[self.key_prefix],
                    args=[root_trace_id, serialized, str(max(1, int(ttl_seconds)))],
                )
                return [
                    r.decode("utf-8", errors="replace") if isinstance(r, (bytes, bytearray)) else str(r)
                    for r in (res or [])
                ]
            except Exception as ex:
                logger.debug("[RedisStateBackend] Lua revoke fallback: %s", ex)

        # Transactional fallback for fake/minimal Redis clients without Lua eval
        queue = [root_trace_id]
        visited: Set[str] = set()
        revoked: List[str] = []
        while queue:
            curr = queue.pop(0)
            if curr in visited:
                continue
            visited.add(curr)
            revoked.append(curr)
            self.set(f"revoked:{curr}", payload, ttl_seconds=ttl_seconds)
            for ch in self.smembers(f"trace_children:{curr}"):
                if ch not in visited:
                    queue.append(ch)
        return revoked


_GLOBAL_STATE_BACKEND: Optional[StateBackend] = None
_STATE_BACKEND_LOCK = threading.Lock()
_EXPLICIT_SHARED_BACKEND: bool = False


def get_state_backend() -> StateBackend:
    """Returns process-wide StateBackend (Redis when configured, else InMemoryStateBackend)."""
    global _GLOBAL_STATE_BACKEND
    with _STATE_BACKEND_LOCK:
        if _GLOBAL_STATE_BACKEND is None:
            redis_url = os.getenv("CAUSANT_REDIS_URL") or os.getenv("REDIS_URL")
            if redis_url:
                try:
                    cand = RedisStateBackend(redis_url=redis_url)
                    if hasattr(cand._client, "ping"):
                        cand._client.ping()
                    _GLOBAL_STATE_BACKEND = cand
                    logger.info("[StateBackend] Initialized RedisStateBackend.")
                except Exception as exc:
                    logger.warning("[StateBackend] Redis init failed (%s); falling back to InMemoryStateBackend.", exc)
                    _GLOBAL_STATE_BACKEND = InMemoryStateBackend()
            else:
                _GLOBAL_STATE_BACKEND = InMemoryStateBackend()
        return _GLOBAL_STATE_BACKEND


def set_state_backend(backend: StateBackend) -> StateBackend:
    global _GLOBAL_STATE_BACKEND, _EXPLICIT_SHARED_BACKEND
    with _STATE_BACKEND_LOCK:
        _GLOBAL_STATE_BACKEND = backend
        _EXPLICIT_SHARED_BACKEND = True
        return _GLOBAL_STATE_BACKEND


def reset_state_backend() -> None:
    global _GLOBAL_STATE_BACKEND, _EXPLICIT_SHARED_BACKEND
    with _STATE_BACKEND_LOCK:
        _GLOBAL_STATE_BACKEND = None
        _EXPLICIT_SHARED_BACKEND = False


def resolve_store_backend(explicit_backend: Optional[StateBackend] = None) -> StateBackend:
    """Resolves a store's backend: explicit > global shared (set_state_backend/Redis) > isolated local."""
    if explicit_backend is not None:
        return explicit_backend
    if _EXPLICIT_SHARED_BACKEND or os.getenv("CAUSANT_REDIS_URL") or os.getenv("REDIS_URL"):
        return get_state_backend()
    return InMemoryStateBackend()


# ============================================================================
# TRANSITIVE SUB-AGENT REVOCATION & KILL-SWITCH (ASI10)
# ============================================================================

def register_trace_lineage(
    parent_trace_id: str,
    child_trace_id: str,
    backend: Optional[StateBackend] = None,
    ttl_seconds: float = 86400.0,
) -> None:
    """Links `parent_trace_id -> child_trace_id` for O(1) transitive kill-switch cascading."""
    if not parent_trace_id or not child_trace_id or parent_trace_id == child_trace_id:
        return
    be = backend or get_state_backend()
    be.sadd(f"trace_children:{parent_trace_id}", child_trace_id, ttl_seconds=ttl_seconds)
    be.set(f"trace_parent:{child_trace_id}", parent_trace_id, ttl_seconds=ttl_seconds)

    # Propagate existing revocation down to newly spawned child
    revoked, reason = is_trace_revoked(parent_trace_id, backend=be)
    if revoked:
        be.set(
            f"revoked:{child_trace_id}",
            {"revoked": True, "root_trace_id": parent_trace_id, "reason": reason or "Parent trace revoked", "revoked_at": time.time()},
            ttl_seconds=ttl_seconds,
        )


def revoke_trace_tree(
    root_trace_id: str,
    reason: str = "Security kill-switch triggered",
    backend: Optional[StateBackend] = None,
    ttl_seconds: float = 86400.0,
) -> Dict[str, Any]:
    """
    Atomically revokes `root_trace_id` AND all descendant delegated child trace IDs.
    Returns audit summary with every revoked trace ID.
    """
    be = backend or get_state_backend()
    payload = {
        "revoked": True,
        "root_trace_id": root_trace_id,
        "reason": reason,
        "revoked_at": time.time(),
    }
    if hasattr(be, "revoke_trace_tree_atomic"):
        revoked_ids = be.revoke_trace_tree_atomic(root_trace_id, payload, ttl_seconds=ttl_seconds)
    else:
        queue = [root_trace_id]
        visited: Set[str] = set()
        revoked_ids = []
        while queue:
            curr = queue.pop(0)
            if curr in visited:
                continue
            visited.add(curr)
            revoked_ids.append(curr)
            be.set(f"revoked:{curr}", payload, ttl_seconds=ttl_seconds)
            for ch in be.smembers(f"trace_children:{curr}"):
                if ch not in visited:
                    queue.append(ch)

    logger.critical(
        "[ASI10 KILL-SWITCH] Revoked trace tree rooted at '%s' (%d trace(s): %s). Reason: %s",
        root_trace_id, len(revoked_ids), revoked_ids, reason,
    )
    return {
        "root_trace_id": root_trace_id,
        "revoked_traces": revoked_ids,
        "count": len(revoked_ids),
        "reason": reason,
    }


def is_trace_revoked(
    trace_id: Optional[str],
    backend: Optional[StateBackend] = None,
) -> Tuple[bool, Optional[str]]:
    """O(1) kill-switch revocation check for a trace or delegated child trace."""
    if not trace_id:
        return False, None
    be = backend or get_state_backend()
    rec = be.get(f"revoked:{trace_id}")
    if isinstance(rec, dict) and rec.get("revoked"):
        return True, str(rec.get("reason") or "Trace revoked by ASI10 kill-switch")
    return False, None


def save_trace_cce(
    cce: Any,
    backend: Optional[StateBackend] = None,
    ttl_seconds: float = 3600.0,
) -> None:
    """Persists active CausantContextEnvelope snapshot to StateBackend for multi-pod sharing."""
    if cce is None or not getattr(cce, "trace_id", None):
        return
    be = backend or get_state_backend()
    data = cce.model_dump(mode="json") if hasattr(cce, "model_dump") else dict(cce)
    be.set(f"cce:{cce.trace_id}", data, ttl_seconds=ttl_seconds)


def load_trace_cce(
    trace_id: str,
    model_cls: Any = None,
    backend: Optional[StateBackend] = None,
) -> Optional[Any]:
    """Loads active CausantContextEnvelope snapshot from StateBackend."""
    if not trace_id:
        return None
    be = backend or get_state_backend()
    raw = be.get(f"cce:{trace_id}")
    if not isinstance(raw, dict):
        return None
    if model_cls is not None and hasattr(model_cls, "model_validate"):
        try:
            return model_cls.model_validate(raw)
        except Exception:
            return None
    return raw


__all__ = [
    "TRACE_REVOKED_KILL_SWITCH",
    "StateBackend",
    "InMemoryStateBackend",
    "RedisStateBackend",
    "get_state_backend",
    "set_state_backend",
    "reset_state_backend",
    "resolve_store_backend",
    "register_trace_lineage",
    "revoke_trace_tree",
    "is_trace_revoked",
    "save_trace_cce",
    "load_trace_cce",
]
