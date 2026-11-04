import sys, os, asyncio, json, datetime
sys.path.insert(0, os.path.abspath('apps/causant-cloud'))
from src.core.supabase_client import SUPABASE_REST_CLIENT

async def bind_pending_hitl():
    client = await SUPABASE_REST_CLIENT._get_client()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    
    # Find real session IDs from telemetry_sessions
    sess_resp = await client.get("/rest/v1/telemetry_sessions?order=created_at.desc&limit=30")
    sessions = sess_resp.json() if sess_resp.status_code == 200 else []
    
    trading_sess = next((s["session_id"] for s in sessions if "trading" in (s.get("source_repo") or "").lower() or "trade" in s.get("session_id", "").lower()), None)
    odr_sess = next((s["session_id"] for s in sessions if "deep_research" in (s.get("source_repo") or "").lower() or "research" in s.get("session_id", "").lower()), None)
    
    if not trading_sess and sessions:
        trading_sess = sessions[0]["session_id"]
    if not odr_sess and len(sessions) > 1:
        odr_sess = sessions[1]["session_id"]

    print(f"Binding HITL challenges to real sessions: Trading={trading_sess}, ODR={odr_sess}")
    
    ws_id = "16571037-64cf-417a-90de-29f31cc461d2"
    pending_challenges = [
        {
            "challenge_id": "hitl_pending_trading_wire_01",
            "workspace_id": ws_id,
            "trace_id": trading_sess,
            "tool_name": "Portfolio Manager",
            "canonical_args_json": {"symbol": "NVDA", "action": "BUY", "quantity": 500, "limit_price": 142.50},
            "challenge_hash": "c8f1e293a89047bca89102479218abcdf0129847120947192847102938470192",
            "principal_id": "trading_agent_swarm",
            "status": "PENDING",
            "expires_at": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)).isoformat(),
            "created_at": now_iso
        },
        {
            "challenge_id": "hitl_pending_odr_report_02",
            "workspace_id": ws_id,
            "trace_id": odr_sess,
            "tool_name": "final_report_generation",
            "canonical_args_json": {"report_title": "Autonomous LLM Governance Brief", "destinations": ["s3://enterprise-audit/reports/2026/brief.pdf"]},
            "challenge_hash": "f471029471029384710293847102938471029384710293847102938471029384",
            "principal_id": "open_deep_researcher",
            "status": "PENDING",
            "expires_at": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)).isoformat(),
            "created_at": now_iso
        }
    ]

    for chal in pending_challenges:
        res = await SUPABASE_REST_CLIENT.upsert_hitl_challenge(chal)
        print(f"Upserted challenge {chal['challenge_id']}: success={res}")

    # Verify pending count
    p_resp = await client.get("/rest/v1/hitl_challenges?status=eq.PENDING&select=challenge_id,trace_id,tool_name,status")
    print(f"Total PENDING challenges in Supabase now: {len(p_resp.json()) if p_resp.status_code==200 else p_resp.status_code}")
    for it in p_resp.json():
        print(f"  - {it['challenge_id']} bound to session {it['trace_id']} ({it['tool_name']})")

if __name__ == '__main__':
    asyncio.run(bind_pending_hitl())
