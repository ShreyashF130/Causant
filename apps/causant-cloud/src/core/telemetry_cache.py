# apps/causant-cloud/src/core/telemetry_cache.py
"""
High-Performance In-Memory Ring Buffer Telemetry Cache.
Stores the last 200 sessions, nodes, edges, and telemetry events per workspace.
Enables sub-2ms reads for Next.js frontend threat-graph and observability feed.
"""

import time
import collections
import threading
from typing import Dict, Any, List, Optional, Tuple


class TelemetryCache:
    """Thread-safe ring buffer cache guaranteeing sub-2ms frontend response times."""

    def __init__(self, max_items_per_ws: int = 200):
        self.max_items = max_items_per_ws
        self._lock = threading.Lock()
        # workspace_id -> deque of event dicts for /v1/telemetry/{workspace_id}
        self._events: Dict[str, collections.deque] = {}
        # workspace_id -> session_id -> {"nodes": list, "edges": list, "created_at": float}
        self._sessions: Dict[str, Dict[str, Dict[str, Any]]] = {}
        # workspace_id -> deque of session_ids in chronological order
        self._session_order: Dict[str, collections.deque] = {}

    def ingest_batch(
        self,
        workspace_id: str,
        raw_items: List[Dict[str, Any]],
        parsed_nodes: List[Dict[str, Any]],
        parsed_edges: List[Dict[str, Any]]
    ):
        with self._lock:
            if workspace_id not in self._events:
                self._events[workspace_id] = collections.deque(maxlen=self.max_items)
            if workspace_id not in self._sessions:
                self._sessions[workspace_id] = {}
            if workspace_id not in self._session_order:
                self._session_order[workspace_id] = collections.deque(maxlen=self.max_items)

            ws_sessions = self._sessions[workspace_id]
            ws_order = self._session_order[workspace_id]

            # 1. Update Telemetry Event Feed (for GET /v1/telemetry/{workspace_id})
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                if "node_id" in item or "tool_name" in item:
                    node_id = str(item.get("node_id", ""))
                    session_id = str(item.get("session_id", ""))
                    tool_name = str(item.get("tool_name", "unknown_tool"))
                    node_type = str(item.get("node_type", "EVALUATION"))
                    is_tainted = bool(item.get("is_tainted", False))
                    threat_score = float(item.get("threat_score", 0.99 if is_tainted else 0.0))
                    is_blocked = bool(item.get("is_blocked", is_tainted and node_type == "SINK"))
                    category = str(item.get("category", item.get("tier_triggered", "CLEAN")))

                    event = {
                        "node_id": node_id,
                        "session_id": session_id,
                        "tool_name": tool_name,
                        "node_type": node_type,
                        "threat_score": threat_score,
                        "is_tainted": is_tainted,
                        "is_blocked": is_blocked,
                        "category": category,
                        "latency_ms": float(item.get("latency_ms", item.get("evaluation_latency_ms", 1.2))),
                        "created_at": time.time()
                    }
                    self._events[workspace_id].appendleft(event)

            # 2. Update Session Threat Graph (for GET /v1/forensics/{workspace_id}/threat-graph/latest)
            for node in parsed_nodes:
                sess_id = node.get("session_id")
                if not sess_id:
                    continue
                if sess_id not in ws_sessions:
                    # Enforce max sessions boundary
                    if len(ws_sessions) >= self.max_items and ws_order:
                        oldest = ws_order.popleft()
                        ws_sessions.pop(oldest, None)
                    ws_sessions[sess_id] = {
                        "nodes": [],
                        "edges": [],
                        "has_threat": False,
                        "topology_type": "STAR",
                        "updated_at": time.time()
                    }
                    ws_order.append(sess_id)

                sess_rec = ws_sessions[sess_id]
                sess_rec["nodes"].append(node)
                sess_rec["updated_at"] = time.time()
                if node.get("topology_type"):
                    sess_rec["topology_type"] = str(node["topology_type"]).upper()
                if node.get("is_tainted"):
                    sess_rec["has_threat"] = True

            for edge in parsed_edges:
                sess_id = edge.get("session_id")
                if sess_id and sess_id in ws_sessions:
                    ws_sessions[sess_id]["edges"].append(edge)
                    ws_sessions[sess_id]["updated_at"] = time.time()

    def get_latest_threat_graph(self, workspace_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            ws_sessions = self._sessions.get(workspace_id)
            if not ws_sessions:
                return None

            # Prioritize latest tainted session if available, else most recently updated session
            candidate_session = None
            max_tainted_time = 0.0
            max_any_time = 0.0
            latest_any_id = None
            latest_tainted_id = None

            for sess_id, s_data in ws_sessions.items():
                up_time = s_data.get("updated_at", 0.0)
                if up_time > max_any_time:
                    max_any_time = up_time
                    latest_any_id = sess_id
                if s_data.get("has_threat") and up_time > max_tainted_time:
                    max_tainted_time = up_time
                    latest_tainted_id = sess_id

            target_session_id = latest_tainted_id or latest_any_id
            if not target_session_id:
                return None

            s_data = ws_sessions[target_session_id]
            return {
                "session_id": target_session_id,
                "topology_type": s_data.get("topology_type", "STAR"),
                "nodes": list(s_data["nodes"]),
                "edges": list(s_data["edges"]),
                "smcp_tool_manifests": []
            }

    def get_session_threat_graph(self, workspace_id: str, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            ws_sessions = self._sessions.get(workspace_id)
            if not ws_sessions or session_id not in ws_sessions:
                return None
            s_data = ws_sessions[session_id]
            return {
                "session_id": session_id,
                "topology_type": s_data.get("topology_type", "STAR"),
                "nodes": list(s_data["nodes"]),
                "edges": list(s_data["edges"]),
                "smcp_tool_manifests": []
            }

    def list_sessions(self, workspace_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            ws_sessions = self._sessions.get(workspace_id)
            if not ws_sessions:
                return []
            result = []
            for sess_id, s_data in ws_sessions.items():
                nodes = s_data.get("nodes", [])
                is_hitl = any(
                    n.get("status") == "HITL_PENDING"
                    or n.get("taint_status") == "HITL_PENDING"
                    or n.get("verdict") == "HITL_PENDING"
                    or (isinstance(n.get("metadata"), dict) and n.get("metadata", {}).get("taint_status") == "HITL_PENDING")
                    for n in nodes
                )
                is_blocked = any(
                    n.get("status") in ("BLOCKED", "ROLLED_BACK")
                    or n.get("taint_status") in ("BLOCKED", "ROLLED_BACK")
                    or n.get("verdict") in ("BLOCKED", "ROLLED_BACK")
                    or bool(n.get("is_blocked"))
                    for n in nodes
                )
                has_threat = s_data.get("has_threat") or is_blocked or any(bool(n.get("is_tainted")) for n in nodes)

                if is_hitl:
                    session_verdict = "HITL_PENDING"
                    session_taint = "HITL_PENDING"
                    violation_code = "STEP_UP_HITL_REQUIRED"
                elif is_blocked or has_threat:
                    session_verdict = "BLOCKED"
                    session_taint = "TAINTED"
                    violation_code = (
                        next((n.get("violation_code") for n in nodes if n.get("violation_code")), None)
                        or next((n.get("tier_triggered") for n in nodes if n.get("tier_triggered")), None)
                        or (nodes[0].get("metadata", {}).get("violation_code") if nodes and isinstance(nodes[0].get("metadata"), dict) else None)
                        or "POLICY_VIOLATION"
                    )
                else:
                    session_verdict = "ALLOW"
                    session_taint = "CLEAN"
                    violation_code = None

                result.append({
                    "session_id": sess_id,
                    "workspace_id": workspace_id,
                    "topology_type": s_data.get("topology_type", "STAR"),
                    "session_taint": session_taint,
                    "verdict": session_verdict,
                    "violation_code": violation_code,
                    "node_count": len(nodes),
                    "edge_count": len(s_data.get("edges", [])),
                    "updated_at": s_data.get("updated_at", 0.0)
                })
            result.sort(key=lambda x: x.get("updated_at", 0.0), reverse=True)
            return result

    def hydrate_session(
        self,
        workspace_id: str,
        session_id: str,
        topology_type: str,
        nodes: List[Dict[str, Any]],
        edges: List[Dict[str, Any]]
    ):
        with self._lock:
            if workspace_id not in self._sessions:
                self._sessions[workspace_id] = {}
            if workspace_id not in self._session_order:
                self._session_order[workspace_id] = collections.deque(maxlen=self.max_items)
            
            has_threat = any(n.get("is_tainted") or n.get("taint_status") == "TAINTED" for n in nodes)
            self._sessions[workspace_id][session_id] = {
                "nodes": list(nodes),
                "edges": list(edges),
                "has_threat": has_threat,
                "topology_type": topology_type or "STAR",
                "updated_at": time.time()
            }
            if session_id not in self._session_order[workspace_id]:
                self._session_order[workspace_id].append(session_id)

    def get_total_sessions_count(self) -> int:
        with self._lock:
            return sum(len(ws) for ws in self._sessions.values())

    def get_telemetry_events(self, workspace_id: str, limit: int = 150) -> List[Dict[str, Any]]:
        with self._lock:
            events = self._events.get(workspace_id)
            if not events:
                return []
            return list(events)[:min(limit, len(events))]


# Global singleton instance
RECENT_TELEMETRY_CACHE = TelemetryCache(max_items_per_ws=200)
