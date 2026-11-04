import sys, os

def patch_forensics():
    path = "apps/causant-cloud/src/api/v1/forensics.py"
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    # 1. Clean up fake "recruiter" check in enrich_langgraph_dcp_dag
    old_recruiter = 'elif "forward" in tool_n or "recruiter" in tool_n:'
    new_recruiter = 'elif "forward" in tool_n:'
    if old_recruiter in content:
        content = content.replace(old_recruiter, new_recruiter)
        print("Purged 'recruiter' check from enrich_langgraph_dcp_dag")

    # 2. Preserve execution_path in list_workspace_sessions
    old_ram_merge = '''            if sid in merged_map:
                merged_map[sid]["node_count"] = s.get("node_count", merged_map[sid].get("node_count", 0))
                merged_map[sid]["edge_count"] = s.get("edge_count", merged_map[sid].get("edge_count", 0))'''
    new_ram_merge = '''            if sid in merged_map:
                merged_map[sid]["node_count"] = s.get("node_count", merged_map[sid].get("node_count", 0))
                merged_map[sid]["edge_count"] = s.get("edge_count", merged_map[sid].get("edge_count", 0))
                if not merged_map[sid].get("execution_path") and s.get("execution_path"):
                    merged_map[sid]["execution_path"] = s.get("execution_path")'''
    if 'merged_map[sid].get("execution_path")' not in content:
        content = content.replace(old_ram_merge, new_ram_merge, 1)
        print("Updated list_workspace_sessions to preserve execution_path")

    # 3. Add HitlSessionActionPayload and hitl-action endpoint
    hitl_action_code = '''
class HitlSessionActionPayload(BaseModel):
    node_id: Optional[str] = None
    challenge_id: Optional[str] = None
    decision: str = "APPROVED"
    approver_id: Optional[str] = "secops_lead"
    decision_reason: Optional[str] = None


@router.post("/{workspace_id}/sessions/{session_id}/hitl-action")
@router.post("/sessions/{session_id}/hitl-action")
async def execute_session_hitl_action(
    session_id: str,
    payload: HitlSessionActionPayload,
    workspace_id: Optional[str] = None,
    verified_ws: str = Depends(require_workspace_access),
):
    """
    Unified HITL Action endpoint for threat-graph and taint-graph interactive governance:
    - decision: "APPROVED" | "REJECTED" | "TAMPER_TEST"
    - Updates public.hitl_challenges, dcpg_nodes, telemetry_sessions, and security_audit_ledger.
    - On REJECTED / TAMPER_TEST: executes Reverse-Lamport Saga Rollback with compensating edges.
    - Returns full updated graph and execution status.
    """
    target_ws = verified_ws or workspace_id or "16571037-64cf-417a-90de-29f31cc461d2"
    result = await SUPABASE_REST_CLIENT.execute_hitl_action(
        workspace_id=target_ws,
        session_id=session_id,
        node_id=payload.node_id,
        challenge_id=payload.challenge_id,
        decision=payload.decision,
        approver_id=payload.approver_id or "secops_lead",
        decision_reason=payload.decision_reason
    )
    return result
'''

    if 'execute_session_hitl_action' not in content:
        content = content + "\n" + hitl_action_code
        print("Appended execute_session_hitl_action endpoint to forensics.py")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("Successfully patched forensics.py")

if __name__ == "__main__":
    patch_forensics()

