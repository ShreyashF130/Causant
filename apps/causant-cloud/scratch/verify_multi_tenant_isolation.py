import httpx
import asyncio
import uuid
import time
import sys
import os

FRIEND_WS = "c6c9414c-e981-5f7c-81af-cf4c050a58ca"
BENCHMARK_WS = "16571037-64cf-417a-90de-29f31cc461d2"

async def main():
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8000", timeout=10.0) as client:
        # Initial cleanup
        await client.delete(f"/api/v1/forensics/{FRIEND_WS}/sessions/purge")

        print("=" * 70)
        print("STEP 1: Verify Zero Sessions in friend-test workspace (c6c9414c)")
        print("=" * 70)
        r1 = await client.get(f"/api/v1/forensics/{FRIEND_WS}/sessions")
        assert r1.status_code == 200, f"Expected 200, got {r1.status_code}"
        d1 = r1.json()
        print(f"c6c9414c count: {d1.get('count')}, sessions: {len(d1.get('sessions', []))}")
        assert d1.get("count") == 0, f"Expected 0 sessions, got {d1.get('count')}"
        assert len(d1.get("sessions", [])) == 0, "Expected empty sessions list"
        print("  --> PASS: c6c9414c returns exactly 0 sessions.")

        print("\n" + "=" * 70)
        print("STEP 2: Verify Historical Benchmark Workspace (16571037) Remains Intact")
        print("=" * 70)
        r2 = await client.get(f"/api/v1/forensics/{BENCHMARK_WS}/sessions")
        assert r2.status_code == 200, f"Expected 200, got {r2.status_code}"
        d2 = r2.json()
        print(f"16571037 count: {d2.get('count')}, sessions: {len(d2.get('sessions', []))}")
        assert d2.get("count") > 0, "Expected benchmark sessions to be present!"
        print(f"  --> PASS: 16571037 has {d2.get('count')} sessions intact.")

        print("\n" + "=" * 70)
        print("STEP 3: Ingest 1 Test Trace into friend-test (c6c9414c) and Verify Isolation")
        print("=" * 70)
        test_session_id = str(uuid.uuid4())
        test_node_id = str(uuid.uuid4())
        test_payload = {
            "workspace_id": FRIEND_WS,
            "session_id": test_session_id,
            "items": [
                {
                    "node_id": test_node_id,
                    "session_id": test_session_id,
                    "tool_name": "friend_test_probe_tool",
                    "node_type": "TRANSFORMATION",
                    "step_index": 0,
                    "is_tainted": False,
                    "threat_score": 0.0,
                    "category": "CLEAN",
                    "source_repo": "friend-test-repo"
                }
            ],
            "nodes": [
                {
                    "node_id": test_node_id,
                    "session_id": test_session_id,
                    "workspace_id": FRIEND_WS,
                    "tool_name": "friend_test_probe_tool",
                    "node_type": "TRANSFORMATION",
                    "step_index": 0,
                    "is_tainted": False,
                    "risk_score": 0.0,
                    "taint_status": "CLEAN",
                    "source_repo": "friend-test-repo"
                }
            ],
            "edges": []
        }

        ingest_headers = {
            "x-causant-api-key": "cau_live_c6c9414ce9815f7c81afcf4c",
            "x-causant-workspace-id": FRIEND_WS
        }
        ingest_res = await client.post("/v1/telemetry/ingest", json=test_payload, headers=ingest_headers)
        print(f"Ingestion status: {ingest_res.status_code}")
        assert ingest_res.status_code in (200, 202), f"Ingestion failed: {ingest_res.text}"

        # Allow background ingestion buffer to flush
        await asyncio.sleep(1.0)

        # Check that it appears in FRIEND_WS
        r_friend = await client.get(f"/api/v1/forensics/{FRIEND_WS}/sessions")
        d_friend = r_friend.json()
        friend_session_ids = [s["session_id"] for s in d_friend.get("sessions", [])]
        print(f"friend-test sessions after ingest: {friend_session_ids}")
        assert test_session_id in friend_session_ids, f"Expected {test_session_id} in friend sessions!"
        print("  --> PASS: Test trace appeared in friend-test workspace!")

        # Check that it DOES NOT appear in BENCHMARK_WS
        r_bench = await client.get(f"/api/v1/forensics/{BENCHMARK_WS}/sessions")
        d_bench = r_bench.json()
        bench_session_ids = [s["session_id"] for s in d_bench.get("sessions", [])]
        assert test_session_id not in bench_session_ids, "LEAK DETECTED: friend test trace found in benchmark workspace!"
        print("  --> PASS: Zero cross-tenant leakage! Trace NOT present in benchmark workspace.")

        # Clean up test trace
        print("\n" + "=" * 70)
        print("STEP 4: Clean Up Test Trace via Purge API")
        print("=" * 70)
        purge_res = await client.delete(f"/api/v1/forensics/{FRIEND_WS}/sessions/purge")
        assert purge_res.status_code == 200, f"Purge failed: {purge_res.text}"
        print(f"Purge API response: {purge_res.json()}")

        # Final verification that friend-test is back to 0
        r_friend_final = await client.get(f"/api/v1/forensics/{FRIEND_WS}/sessions")
        d_friend_final = r_friend_final.json()
        print(f"friend-test final count: {d_friend_final.get('count')}")
        assert d_friend_final.get("count") == 0, "Expected 0 sessions after cleanup"
        print("  --> PASS: friend-test cleanly reset to 0 sessions.")

        print("\n" + "=" * 70)
        print("ALL AUDIT CHECKS PASSED WITH 100% SUCCESS!")
        print("=" * 70)

if __name__ == "__main__":
    asyncio.run(main())
