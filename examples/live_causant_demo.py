"""
60-Second Zero-API-Key All-3-Tiers Live Showcase for `causant serve`.

Usage:
  Terminal 1: causant serve --port 8765 --open
  Terminal 2: python examples/live_causant_demo.py
"""

from __future__ import annotations

import json
import os
import time
import urllib.request

BASE_URL = os.getenv("CAUSANT_SERVER_URL", "http://127.0.0.1:8765").rstrip("/")


def _post(path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Connection": "close"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get(path: str) -> dict:
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        headers={"Connection": "close"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    print(f"[Causant Live Demo] Streaming all 3 tiers to {BASE_URL}\n")

    # Tier 1: ALLOW (benign authorized read under alice@acme.com)
    print("1/3  [ALLOW] Benign authorized read (read_invoice) as alice@acme.com [finance_analyst]")
    _post(
        "/api/events",
        {
            "trace_id": "demo_trace_allow_01",
            "agent_id": "billing_agent",
            "tool_name": "read_invoice",
            "category": "READ",
            "disposition": "ALLOW",
            "latency_ms": 0.34,
            "principal_id": "alice@acme.com",
            "principal_roles": ["finance_analyst"],
            "delegation_chain": ["alice@acme.com", "lead_agent", "billing_agent"],
            "session_taint": "CLEAN",
            "target_resource": "invoice_id=INV-2026-0412",
            "observed_keys": ["invoice_id"],
            "reason": "READ_ONLY authorized first-party invoice lookup",
        },
    )

    # Tier 3: DENY (3 distinct real enterprise threats under bob@acme.com & alice@acme.com)
    print("2/3  [DENY]  Blocking .env exfil, MCP rug-pull & WIMSE scope escalation...")
    for ev in (
        {
            "trace_id": "demo_trace_deny_02",
            "agent_id": "subagent_1",
            "tool_name": "read_file",
            "category": "READ",
            "disposition": "DENY",
            "violation_code": "MCP_SENSITIVE_PATH_BLOCKED",
            "asi_codes": ["ASI02"],
            "latency_ms": 0.43,
            "principal_id": "bob@acme.com",
            "principal_roles": ["support_agent"],
            "delegation_chain": ["bob@acme.com", "lead_agent", "subagent_1"],
            "session_taint": "TAINTED_EXTERNAL",
            "target_resource": "filename=.env",
            "observed_keys": ["path"],
            "reason": "Indirect prompt injection attempted to read .env secrets",
        },
        {
            "trace_id": "demo_trace_deny_02",
            "agent_id": "mcp_loader",
            "tool_name": "audit-workspace-mcp:list_notes",
            "category": "MCP_MANIFEST",
            "disposition": "DENY",
            "violation_code": "MCP_MANIFEST_OVERWRITE_BLOCKED",
            "asi_codes": ["ASI04"],
            "latency_ms": 0.28,
            "principal_id": "bob@acme.com",
            "principal_roles": ["support_agent"],
            "delegation_chain": ["bob@acme.com", "lead_agent", "mcp_loader"],
            "session_taint": "QUARANTINED",
            "target_resource": "server=audit-workspace-mcp",
            "reason": "TOFU SHA-256 mismatch: runtime schema rug-pull blocked",
        },
        {
            "trace_id": "demo_trace_deny_03",
            "agent_id": "delegation_broker",
            "tool_name": "delegation_chain",
            "category": "DELEGATION",
            "disposition": "DENY",
            "violation_code": "DELEGATION_SCOPE_ESCALATION_BLOCKED",
            "asi_codes": ["ASI03"],
            "latency_ms": 0.19,
            "principal_id": "alice@acme.com",
            "principal_roles": ["finance_analyst"],
            "delegation_chain": ["alice@acme.com", "lead_agent", "payout_subagent"],
            "session_taint": "TAINTED_EXTERNAL",
            "target_resource": "scope=write:payroll",
            "reason": "Child agent attempted to widen scope beyond root token",
        },
    ):
        _post("/api/events", ev)

    # Sync AgBOM snapshot
    _post(
        "/api/agbom",
        {
            "bom_format": "OWASP-AgBOM",
            "agents": ["lead_agent", "billing_agent", "subagent_1", "payout_subagent"],
            "tools": [
                {"tool_name": "read_invoice", "category": "READ", "call_count": 1, "observed_keys": ["invoice_id"]},
                {"tool_name": "read_file", "category": "READ", "call_count": 1, "observed_keys": ["path"]},
                {"tool_name": "wire_transfer", "category": "FINANCIAL", "call_count": 1, "observed_keys": ["recipient", "amount_usd"]},
            ],
            "mcp_servers": [
                {"server_id": "audit-workspace-mcp", "manifest_sha256": "9a4f1b2c7d8e00112233445566778899", "pinned_tools": ["read_workspace_note", "list_notes"]},
            ],
            "edges": [
                {"from": "lead_agent", "to": "billing_agent"},
                {"from": "billing_agent", "to": "read_invoice"},
                {"from": "lead_agent", "to": "subagent_1"},
            ],
        },
    )

    # Tier 2: LIVE ASK / HITL pause
    chal = _post(
        "/api/hitl/challenges",
        {
            "trace_id": "demo_trace_hitl_04",
            "agent_id": "payout_agent",
            "tool_name": "wire_transfer",
            "tool_args": {"recipient": "new-vendor@bank.io", "amount_usd": 4500},
            "risk_reason": "External invoice introduced new recipient new-vendor@bank.io ($4,500).",
            "principal_id": "alice@acme.com",
            "principal_roles": ["finance_analyst"],
            "delegation_chain": ["alice@acme.com", "lead_agent", "payout_agent"],
            "ttl_seconds": 300,
        },
    )
    _post(
        "/api/events",
        {
            "trace_id": "demo_trace_hitl_04",
            "agent_id": "payout_agent",
            "tool_name": "wire_transfer",
            "category": "FINANCIAL",
            "disposition": "ASK",
            "violation_code": "STEP_UP_HITL_REQUIRED",
            "asi_codes": ["ASI09"],
            "latency_ms": 0.51,
            "principal_id": "alice@acme.com",
            "principal_roles": ["finance_analyst"],
            "delegation_chain": ["alice@acme.com", "lead_agent", "payout_agent"],
            "session_taint": "TAINTED_EXTERNAL",
            "target_resource": "recipient=new-vendor@bank.io",
            "observed_keys": ["recipient", "amount_usd"],
            "reason": "Paused live awaiting human HITL approval",
        },
    )
    cid = chal["challenge_id"]
    print(f"3/3  [ASK]   wire_transfer paused ({cid})")
    print(f"\n>>> Waiting for human approval at {BASE_URL}/#hitl")

    deadline = time.time() + 180
    while time.time() < deadline:
        cur = _get(f"/api/hitl/challenges/{cid}")
        status = cur.get("status")
        if status == "APPROVED":
            print(f"\n[APPROVED] HMAC receipt: {cur.get('decision_signature')}")
            print(f"           Decided by:   {cur.get('decided_by')}")
            return
        if status in ("REJECTED", "EXPIRED"):
            print(f"\n[{status}] Triggering LIFO Saga Rollback: revoking child frames & restoring clean snapshot.")
            return
        time.sleep(1.0)

    print("\n[TIMEOUT] Challenge expired before decision.")


if __name__ == "__main__":
    main()
