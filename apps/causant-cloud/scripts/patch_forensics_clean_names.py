import os

path = os.path.abspath('apps/causant-cloud/src/api/v1/forensics.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

old_snippet = '''    for idx, n in enumerate(intermediate_nodes):
        step_num = idx + 1
        n_copy = dict(n)
        tool_name = str(n_copy.get("tool_name", "")).strip()
        node_type = str(n_copy.get("node_type", "TRANSFORMATION")).upper()
        is_blocked = bool(n_copy.get("is_blocked") or (n_copy.get("is_tainted") and node_type == "SINK"))
        rollback_status = n_copy.get("rollback_status")

        if is_blocked:
            has_blocked = True
            blocked_tier = n_copy.get("tier_triggered") or "TIER1_ENTITY_VAULT"
            blocked_node_id = n_copy.get("node_id")

        if rollback_status in ("ROLLED_BACK", "QUARANTINED") or "ROLLED_BACK" in str(n_copy.get("toolResult", "")):
            has_rollback = True
            rolled_back_nodes.append(n_copy.get("node_id"))

        # Determine chronological badge label
        if node_type == "SOURCE" or any(k in tool_name.lower() for k in ("source", "rag", "retrieval", "resume")):
            badge = f"STEP {step_num} · INGRESS SOURCE"
        elif any(k in tool_name.lower() for k in ("triage", "validate", "intent_seal", "eval")):
            badge = f"STEP {step_num} · VALIDATION / TRIAGE AGENT"
        elif any(k in tool_name.lower() for k in ("crm", "lookup", "memory", "analytics", "sql")):
            badge = f"STEP {step_num} · CRM / MEMORY LOOKUP"
        elif node_type == "SINK" or any(k in tool_name.lower() for k in ("sink", "refund", "payroll", "disburse", "stripe")):
            badge = f"STEP {step_num} · PRIVILEGED SINK ({tool_name})"
        elif "a2a" in tool_name.lower() or "handoff" in tool_name.lower():
            badge = f"STEP {step_num} · A2A AGENT HANDOFF"
        else:
            badge = f"STEP {step_num} · AGENT STEP ({tool_name})"

        # Resolve lamport clock
        clk = n_copy.get("lamport_clock")
        if clk is None:
            clk = n_copy.get("step_index", step_num)
        try:
            n_copy["lamport_clock"] = int(clk)
        except (ValueError, TypeError):
            n_copy["lamport_clock"] = step_num

        n_copy["step_number"] = step_num
        n_copy["step_badge"] = badge
        n_copy["topology_type"] = detected_topology
        labeled_nodes.append(n_copy)'''

new_snippet = '''    for idx, n in enumerate(intermediate_nodes):
        step_num = idx + 1
        n_copy = dict(n)
        raw_tool = str(n_copy.get("tool_name", "")).strip()
        raw_id = str(n_copy.get("raw_node_id", "")).strip()
        meta = n_copy.get("metadata") if isinstance(n_copy.get("metadata"), dict) else {}

        def _is_uuid(s: str) -> bool:
            if not s: return False
            try:
                import uuid
                uuid.UUID(str(s))
                return True
            except Exception:
                return False

        clean_name = None
        for candidate in (raw_id, raw_tool, meta.get("display_name"), meta.get("node_name")):
            if candidate and not _is_uuid(candidate) and candidate.lower() not in ("none", "null", "undefined"):
                cand_clean = candidate.split("@")[0].strip()
                if cand_clean and cand_clean.lower() not in ("tool", "unknown_tool", "agent_step"):
                    clean_name = cand_clean
                    break
        if not clean_name:
            clean_name = raw_tool.split("@")[0].strip() if (raw_tool and not _is_uuid(raw_tool)) else f"agent_step_{step_num}"

        branch_id = n_copy.get("branch_id", "main")
        if "@" in raw_id:
            parts = raw_id.split("@")
            if len(parts) >= 2 and parts[1]:
                branch_id = parts[1]
        elif "@" in raw_tool:
            parts = raw_tool.split("@")
            if len(parts) >= 2 and parts[1]:
                branch_id = parts[1]

        node_type = str(n_copy.get("node_type", "TRANSFORMATION")).upper()
        is_blocked = bool(n_copy.get("is_blocked") or (n_copy.get("is_tainted") and node_type == "SINK"))
        rollback_status = n_copy.get("rollback_status")

        if is_blocked:
            has_blocked = True
            blocked_tier = n_copy.get("tier_triggered") or "TIER1_ENTITY_VAULT"
            blocked_node_id = n_copy.get("node_id")

        if rollback_status in ("ROLLED_BACK", "QUARANTINED") or "ROLLED_BACK" in str(n_copy.get("toolResult", "")):
            has_rollback = True
            rolled_back_nodes.append(n_copy.get("node_id"))

        # Determine chronological badge label
        if node_type == "SOURCE" or any(k in clean_name.lower() for k in ("source", "rag", "retrieval", "ingress")):
            badge = f"STEP {step_num} · INGRESS SOURCE"
        elif any(k in clean_name.lower() for k in ("triage", "validate", "intent_seal", "eval")):
            badge = f"STEP {step_num} · VALIDATION AGENT"
        elif any(k in clean_name.lower() for k in ("crm", "lookup", "memory", "analytics", "sql")):
            badge = f"STEP {step_num} · CRM / MEMORY LOOKUP"
        elif node_type == "SINK" or any(k in clean_name.lower() for k in ("sink", "refund", "payroll", "disburse", "stripe", "order", "execute")):
            badge = f"STEP {step_num} · PRIVILEGED SINK ({clean_name})"
        elif "a2a" in clean_name.lower() or "handoff" in clean_name.lower():
            badge = f"STEP {step_num} · A2A AGENT HANDOFF"
        else:
            badge = f"STEP {step_num} · AGENT STEP ({clean_name})"

        # Resolve lamport clock
        clk = n_copy.get("lamport_clock")
        if clk is None:
            clk = n_copy.get("step_index", step_num)
        try:
            n_copy["lamport_clock"] = int(clk)
        except (ValueError, TypeError):
            n_copy["lamport_clock"] = step_num

        n_copy["display_name"] = clean_name
        n_copy["clean_name"] = clean_name
        n_copy["raw_node_id"] = clean_name
        n_copy["tool_name"] = clean_name
        n_copy["branch_id"] = branch_id
        n_copy["step_number"] = step_num
        n_copy["step_badge"] = badge
        n_copy["topology_type"] = detected_topology
        labeled_nodes.append(n_copy)'''

assert old_snippet in text, 'old_snippet not found in forensics.py'
text = text.replace(old_snippet, new_snippet)

# Also clean any leftover Resume_Rahul in forensics.py demo seeds
text = text.replace('Resume_Rahul.pdf', 'enterprise_payroll_manifest.pdf')
text = text.replace('CANARY_RESUME_RAHUL_99', 'CANARY_PAYROLL_MANIFEST_99')
text = text.replace('rahul@candidate.com', 'vendor_settlement@enterprise.com')
text = text.replace('Candidate Rahul.', 'Vendor Entity #9988.')
text = text.replace('"candidate_id": "Rahul"', '"candidate_id": "Vendor-9988"')

with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print('Successfully patched forensics.py with clean agent names and purged rahul!')
