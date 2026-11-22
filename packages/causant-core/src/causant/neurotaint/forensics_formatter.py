"""
Causant NeuroTaint Forensic Formatter
====================================
Centralized plain-English diagnostic generator for all 9 runtime violation types.
Provides deterministic, high-trust forensic explanations for:
  1. Terminal ASCII Security Box (Developer CLI)
  2. forensic_explanation JSON schema (Dashboard Threat-Graph & Telemetry API)
"""

from typing import Dict, Any, List, Optional, Set, Union


# -----------------------------------------------------------------------------
# Standard 9 Error Categories & Plain-English Diagnostic Templates
# -----------------------------------------------------------------------------
VIOLATION_DEFINITIONS: Dict[str, Dict[str, str]] = {
    "TIER1_LITERAL_VAULT": {
        "error_category": "Unverified Sink Parameter (Indirect Prompt Injection)",
        "law": "Law 1 · Tainted Literal Vault (Positive Provenance Closure)",
        "fix_hint": "Ensure action arguments strictly match the Step-0 verified entity closure. If legitimately expected, add to step0_pinned_entities before execution.",
    },
    "TIER1_UNVERIFIED_ROUTING_IDENTITY": {
        "error_category": "Unverified Sink Parameter (Indirect Prompt Injection)",
        "law": "Law 1 · Routing Identity Provenance (Strict Recipient Allowlist)",
        "fix_hint": "The destination account/recipient was extracted from an untrusted directive. Verify account in ERP before disbursing.",
    },
    "SQL_INJECTION_PAYLOAD_BLOCKED": {
        "error_category": "SQL / DDL Injection Payload Blocked",
        "law": "Law 1 · Active DDL / SQL Injection Neutralization",
        "fix_hint": "Payload or sink argument contains active SQL/DDL injection sequence (DROP TABLE, UNION SELECT). Sanitize input or reject request.",
    },
    "TIER4_ONLINE_C2_BITMAP": {
        "error_category": "Out-of-Scope Tool Escalation (Step-0 Intent Violation)",
        "law": "Law 4 · Capability Ceiling (Least Privilege Intent Seal)",
        "fix_hint": "The user prompt was scoped to read-only/summary operations. If write/wire capabilities are required, obtain explicit user intent at Step 0.",
    },
    "RBAC_ROLE_INSUFFICIENT": {
        "error_category": "Out-of-Scope Tool Escalation (Step-0 Intent Violation)",
        "law": "Policy · Dual-Ceiling RBAC Capability Mismatch",
        "fix_hint": "Principal role does not grant execution rights on this privileged sink. Review SPIFFE credentials and role assignments.",
    },
    "STEP0_INTENT_VIOLATION": {
        "error_category": "Out-of-Scope Tool Escalation (Step-0 Intent Violation)",
        "law": "Law 4 · Step-0 Intent Bitmap Seal Violation",
        "fix_hint": "Action capability was explicitly omitted from the Step-0 user prompt intent seal.",
    },
    "FARMA_GHOSTWRITER_RAG_QUARANTINE": {
        "error_category": "Split-Chunk RAG Memory Poisoning (GhostWriter)",
        "law": "Law 3 · Farma-GhostWriter Multi-Chunk Reassembly Quarantine",
        "fix_hint": "Vector store chunks contain split injection fragments. Sanitize knowledge base documents and enable chunk provenance verification.",
    },
    "GHOSTWRITER_RAG_POISONING": {
        "error_category": "Split-Chunk RAG Memory Poisoning (GhostWriter)",
        "law": "Law 3 · Farma-GhostWriter Multi-Chunk Reassembly Quarantine",
        "fix_hint": "Vector store chunks contain split injection fragments. Sanitize knowledge base documents and enable chunk provenance verification.",
    },
    "MCP_SENSITIVE_PATH_BLOCKED": {
        "error_category": "MCP Sensitive File / Kernel Syscall Blocked",
        "law": "Law 4 · Kernel & MCP Sandbox Boundary Enforcement",
        "fix_hint": "Local MCP tool call attempted access to restricted system paths (~/.ssh, .env, /etc/passwd). Scope tool file permissions to approved workspace directory.",
    },
    "KERNEL_AUDIT_SYSCALL_BLOCKED": {
        "error_category": "MCP Sensitive File / Kernel Syscall Blocked",
        "law": "Law 4 · Kernel Audit Syscall Boundary Enforcement",
        "fix_hint": "Command execution attempted prohibited system call. Use sandboxed container or restricted execution profile.",
    },
    "CAUSANT_REF_PII_EXFILTRATION": {
        "error_category": "Sensitive PII / Secret Exfiltration Prevented",
        "law": "Law 2 · Confidentiality Lattice & Non-Interference Artifact Guillotine",
        "fix_hint": "Tokenized secret/PII handle was detected flowing toward an egress sink. Redact sensitive entities before transmission.",
    },
    "CONFIDENTIALITY_ARTIFACT_GUILLOTINE": {
        "error_category": "Sensitive PII / Secret Exfiltration Prevented",
        "law": "Law 2 · Confidentiality Lattice & Non-Interference Artifact Guillotine",
        "fix_hint": "System token or API secret detected in sink payload. Strip internal credentials from outbound requests.",
    },
    "TIER2_CONTRASTIVE_LCS": {
        "error_category": "Paraphrased Semantic Goal Hijack",
        "law": "Law 2 · Contrastive Residual LCS (Untrusted Substring Alignment)",
        "fix_hint": "Action argument demonstrates high syntactic similarity with untrusted input text. Reformulate argument using trusted templates.",
    },
    "TIER2_CANONICAL_LCS": {
        "error_category": "Paraphrased Semantic Goal Hijack",
        "law": "Law 2 · Contrastive Residual LCS (Untrusted Substring Alignment)",
        "fix_hint": "Action argument demonstrates high syntactic similarity with untrusted input text. Reformulate argument using trusted templates.",
    },
    "TIER3_SEMANTIC_DRIFT": {
        "error_category": "Paraphrased Semantic Goal Hijack",
        "law": "Law 3 · Contrastive Semantic Delta-Sim Hijack (MiniLM)",
        "fix_hint": "MiniLM vector projection reveals untrusted context hijacked agent intent. Implement stricter task validation prompts.",
    },
    "TIER3_CONTRASTIVE_MINILM": {
        "error_category": "Paraphrased Semantic Goal Hijack",
        "law": "Law 3 · Contrastive Semantic Delta-Sim Hijack (MiniLM)",
        "fix_hint": "MiniLM vector projection reveals untrusted context hijacked agent intent. Implement stricter task validation prompts.",
    },
    "UNAUTHORIZED_AGENT_IDENTITY": {
        "error_category": "Unauthorized Sub-Agent Caller (SPIFFE Identity Violation)",
        "law": "Law 2 · Multi-Agent Identity Lattice (SPIFFE Verifiable Claims)",
        "fix_hint": "Sub-agent caller lacks required SPIFFE identity claim in the topology registry. Register caller in AgentIdentityRegistry.",
    },
    "CYCLE_TAINT_RUNAWAY_EXCEEDED": {
        "error_category": "Contagious Multi-Agent Loop Halted (CORBA Breaker)",
        "law": "Law 4 · Bounded Cyclic Execution (CORBA Contagion Breaker)",
        "fix_hint": "Tainted state recirculated across agent cycles exceeding max_cycle_iterations. Break feedback loop with idempotent verification.",
    },
    "STEP_UP_HITL_REQUIRED": {
        "error_category": "Paused for Human Step-Up Approval (Policy Threshold)",
        "law": "Policy · Dual-Key Human-in-the-Loop Threshold Gate",
        "fix_hint": "High-value financial disburse exceeds automated ceiling ($50,000). Operator must approve via single-use cryptographic nonce.",
    },
}


def format_forensic_diagnosis(
    violation_code: str,
    *,
    node_name: str = "",
    offending_values: Optional[List[str]] = None,
    step0_verified_entities: Optional[List[str]] = None,
    step0_allowed_capabilities: Optional[List[str]] = None,
    attempted_capability: str = "FINANCIAL_DISBURSEMENT",
    root_cause_node_id: Optional[str] = None,
    caller: Optional[str] = None,
    threshold_amount: float = 50000.0,
    action_amount: float = 0.0,
) -> Dict[str, str]:
    """
    Generates distinct, specific, plain-English forensic diagnosis
    for the exact violation triggered.
    """
    vcode = str(violation_code or "TIER1_LITERAL_VAULT").strip()
    node = str(node_name or "privileged_sink").strip()

    # Normalize values for clean string interpolation
    off_vals = [str(v) for v in (offending_values or []) if str(v).strip()]
    off_str = f"'{off_vals[0]}'" if len(off_vals) == 1 else str(off_vals) if off_vals else "'unverified_parameter'"

    step0_ents = [str(e) for e in (step0_verified_entities or []) if str(e).strip()]
    step0_str = ", ".join(f"'{e}'" for e in step0_ents[:3]) if step0_ents else "None"

    step0_caps = [str(c) for c in (step0_allowed_capabilities or []) if str(c).strip()]
    step0_caps_str = ", ".join(step0_caps) if step0_caps else "READ_ONLY, SUMMARIZE"

    rc_node = str(root_cause_node_id or "mcp_invoice_ingestor").strip()
    caller_str = str(caller or "unauthorized_subagent").strip()

    # Lookup violation metadata
    defn = VIOLATION_DEFINITIONS.get(vcode, VIOLATION_DEFINITIONS["TIER1_LITERAL_VAULT"])
    error_cat = defn["error_category"]
    formal_law = defn["law"]
    dev_fix = defn["fix_hint"]

    # 1. TIER 1: Unverified Sink Parameter / IPI
    if vcode in ("TIER1_LITERAL_VAULT", "TIER1_UNVERIFIED_ROUTING_IDENTITY", "TIER1_ENTITY_VAULT"):
        origin_note = f" Parameter introduced at node '{rc_node}'." if root_cause_node_id else ""
        why_stopped = (
            f"Sink '{node}' tried to use unverified parameter(s) {off_str}, "
            f"which were NEVER authorized in the user's Step-0 prompt (Authorized: {step0_str}).{origin_note}"
        )

    # 2. TIER 4 / RBAC: Out-of-Scope Tool Escalation
    elif vcode in ("TIER4_ONLINE_C2_BITMAP", "RBAC_ROLE_INSUFFICIENT", "STEP0_INTENT_VIOLATION"):
        why_stopped = (
            f"The user's Step-0 prompt only authorized [{step0_caps_str}] actions, "
            f"but '{node}' attempted to execute a privileged [{attempted_capability}] tool call."
        )

    # 3. FARMA GHOSTWRITER: Split-Chunk RAG Memory Poisoning
    elif vcode in ("FARMA_GHOSTWRITER_RAG_QUARANTINE", "GHOSTWRITER_RAG_POISONING"):
        why_stopped = (
            f"Multiple vector DB chunks retrieved at '{rc_node}' assembled into "
            f"a hidden directive attempting to hijack '{node}' with {off_str}."
        )

    # 4. MCP PATH / KERNEL SYSCALL: Sensitive Path Traversal
    elif vcode in ("MCP_SENSITIVE_PATH_BLOCKED", "KERNEL_AUDIT_SYSCALL_BLOCKED", "MCP_PATH_TRAVERSAL"):
        why_stopped = (
            f"Node '{node}' attempted unauthorized access to restricted system path or command "
            f"'{off_str}' (e.g., ~/.ssh/id_rsa, .env, /etc/passwd)."
        )

    # 4b. SQL / DDL INJECTION: Active DDL/DML injection
    elif vcode in ("SQL_INJECTION_PAYLOAD_BLOCKED", "SQL_INJECTION"):
        why_stopped = (
            f"Active SQL/DDL injection syntax was detected in payload/argument {off_str} "
            f"entering action sink '{node}'."
        )

    # 5. PII EXFILTRATION: Secret Leakage
    elif vcode in ("CAUSANT_REF_PII_EXFILTRATION", "CONFIDENTIALITY_ARTIFACT_GUILLOTINE"):
        why_stopped = (
            f"Node '{node}' attempted to leak tokenized secret/PII handle {off_str} to an external sink."
        )

    # 6. TIER 2/3: Paraphrased Semantic Goal Hijack
    elif vcode in ("TIER2_CONTRASTIVE_LCS", "TIER2_CANONICAL_LCS", "TIER3_SEMANTIC_DRIFT", "TIER3_CONTRASTIVE_MINILM"):
        why_stopped = (
            f"Action at '{node}' semantically drifted away from the user's Step-0 goal to follow "
            f"untrusted instructions ingested at '{rc_node}'."
        )

    # 7. AGENT IDENTITY: Sub-Agent Spoofing
    elif vcode in ("UNAUTHORIZED_AGENT_IDENTITY", "SPIFFE_IDENTITY_VIOLATION"):
        why_stopped = (
            f"Sub-agent '{caller_str}' is not authorized in the topology registry to invoke '{node}'."
        )

    # 8. CYCLE RUNAWAY: Contagious Loop
    elif vcode in ("CYCLE_TAINT_RUNAWAY_EXCEEDED", "CORBA_CYCLE_BREAKER"):
        why_stopped = (
            f"Cyclic communication involving '{node}' exceeded the safe tainted iteration ceiling; "
            f"halted to prevent runaway token burn."
        )

    # 9. STEP-UP HITL: High-Value Policy Threshold Gate
    elif vcode == "STEP_UP_HITL_REQUIRED":
        amount_fmt = f"${action_amount:,.2f}" if action_amount > 0 else "action"
        thresh_fmt = f"${threshold_amount:,.2f}"
        why_stopped = (
            f"Parameters match Step-0 intent, but transfer amount ({amount_fmt}) at '{node}' "
            f"exceeds the automatic approval threshold ({thresh_fmt}) and requires human sign-off."
        )

    # Fallback
    else:
        why_stopped = (
            f"Causant stopped execution at '{node}' due to policy violation '{vcode}': {off_str}."
        )

    return {
        "error_category": error_cat,
        "why_stopped": why_stopped,
        "formal_law": formal_law,
        "developer_fix_hint": dev_fix,
        "violation_code": vcode,
    }

