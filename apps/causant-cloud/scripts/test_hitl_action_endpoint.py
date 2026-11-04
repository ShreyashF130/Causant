import sys, os, asyncio
sys.path.insert(0, os.path.abspath('apps/causant-cloud'))
from src.core.supabase_client import SUPABASE_REST_CLIENT

async def test_hitl():
    ws_id = "16571037-64cf-417a-90de-29f31cc461d2"
    # Find a session with nodes
    sessions = await SUPABASE_REST_CLIENT.get_sessions(ws_id, limit=5)
    if not sessions:
        print("No sessions found")
        return
    sess = sessions[0]
    sid = sess["session_id"]
    print(f"Testing HITL action on session: {sid}")
    print(f"Initial execution_path: {' -> '.join(sess.get('execution_path', []))}")
    print(f"Initial verdict: {sess.get('verdict')}")

    # 1. Test APPROVED
    res_appr = await SUPABASE_REST_CLIENT.execute_hitl_action(
        workspace_id=ws_id,
        session_id=sid,
        decision="APPROVED",
        approver_id="secops_lead",
        decision_reason="Unit test verification of HITL Approval"
    )
    print("APPROVED Result success:", res_appr.get("success"), "verdict:", res_appr.get("verdict"))

    # 2. Test REJECTED (Saga Rollback)
    res_rej = await SUPABASE_REST_CLIENT.execute_hitl_action(
        workspace_id=ws_id,
        session_id=sid,
        decision="REJECTED",
        approver_id="secops_lead",
        decision_reason="Unit test verification of HITL Reject & Saga Rollback"
    )
    print("REJECTED Result success:", res_rej.get("success"), "verdict:", res_rej.get("verdict"))
    if res_rej.get("graph"):
        edges = res_rej["graph"].get("edges", [])
        saga_edges = [e for e in edges if e.get("flow_class") == "SAGA_COMPENSATION" or (e.get("metadata") or {}).get("is_compensation")]
        print(f"Graph nodes count: {len(res_rej['graph'].get('nodes', []))}, total edges: {len(edges)}, saga compensation edges: {len(saga_edges)}")

if __name__ == "__main__":
    asyncio.run(test_hitl())

