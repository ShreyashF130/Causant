import os

def patch_forensics():
    path = os.path.abspath('apps/causant-cloud/src/api/v1/forensics.py')
    with open(path, 'r', encoding='utf-8') as f:
        text = f.read().replace('\r\n', '\n')

    # 1. Update _persist_hitl_event_background
    old_hitl = """async def _persist_hitl_event_background(workspace_id: str, event_type: str, payload_data: Dict[str, Any]):
    \"\"\"
    Non-blocking background persistence worker executing audit writes to Supabase.
    Runs asynchronously outside the critical request path to maintain < 2ms latency.
    \"\"\"
    from src.core.database import get_pool
    pool = get_pool()
    if not pool:
        return
    try:
        async with pool.acquire(timeout=2.0) as conn:
            await conn.execute(
                \"\"\"
                INSERT INTO public.security_events (
                    workspace_id, event_type, payload, created_at
                ) VALUES ($1, $2, $3, NOW())
                \"\"\",
                workspace_id,
                event_type,
                json.dumps(payload_data)
            )
    except Exception as ex:
        logger.debug(f"[HITL Background Persistence] DB event write skipped: {ex}")"""

    new_hitl = """async def _persist_hitl_event_background(workspace_id: str, event_type: str, payload_data: Dict[str, Any]):
    \"\"\"
    Non-blocking background persistence worker executing audit writes to Supabase.
    Runs asynchronously outside the critical request path to maintain < 2ms latency.
    \"\"\"
    from src.core.database import get_pool
    from src.core.supabase_client import SUPABASE_REST_CLIENT

    # 1. Upsert challenge to durable public.hitl_challenges
    try:
        challenge_record = dict(payload_data)
        challenge_record["workspace_id"] = workspace_id
        await SUPABASE_REST_CLIENT.upsert_hitl_challenge(challenge_record)
    except Exception as ex:
        logger.warning(f"[HITL Background Persistence] Supabase challenge upsert failed: {ex}")

    # 2. Append to public.security_audit_ledger
    try:
        event_id = f"audit_hitl_{payload_data.get('challenge_id', uuid.uuid4().hex[:8])}_{int(time.time()*1000)}"
        await SUPABASE_REST_CLIENT.append_audit_ledger({
            "event_id": event_id,
            "workspace_id": workspace_id,
            "trace_id": str(payload_data.get("trace_id", "")),
            "challenge_id": payload_data.get("challenge_id"),
            "event_type": event_type,
            "actor_id": payload_data.get("principal_id", "system"),
            "tool_name": payload_data.get("tool_name"),
            "verdict": payload_data.get("status", "PENDING"),
            "details": payload_data,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        })
    except Exception as ex:
        logger.warning(f"[HITL Background Persistence] Audit ledger append failed: {ex}")

    # 3. Also write to asyncpg pool if available
    pool = get_pool()
    if not pool:
        return
    try:
        async with pool.acquire(timeout=2.0) as conn:
            await conn.execute(
                \"\"\"
                INSERT INTO public.security_events (
                    workspace_id, event_type, payload, created_at
                ) VALUES ($1, $2, $3, NOW())
                \"\"\",
                workspace_id,
                event_type,
                json.dumps(payload_data)
            )
    except Exception as ex:
        logger.debug(f"[HITL Background Persistence] DB event write skipped: {ex}")"""

    text = text.replace(old_hitl, new_hitl)

    # 2. Update get_session_threat_graph
    old_graph = """    # 2. Read-Through to L2 Supabase
    db_graph = await SUPABASE_REST_CLIENT.get_session_graph(target_ws, session_id)
    if db_graph and db_graph.get("nodes"):
        RECENT_TELEMETRY_CACHE.hydrate_session(
            target_ws,
            session_id,
            db_graph.get("topology_type", "STAR"),
            db_graph["nodes"],
            db_graph.get("edges", [])
        )"""

    new_graph = """    # 2. Read-Through to L2 Supabase
    db_graph = await SUPABASE_REST_CLIENT.get_session_graph(target_ws, session_id)
    if db_graph and db_graph.get("nodes"):
        if len(db_graph.get("nodes", [])) >= 2 and len(db_graph.get("edges", [])) == 0:
            nodes_list = sorted(
                db_graph["nodes"],
                key=lambda x: (int(x.get("lamport_clock", 0)), int(x.get("execution_seq", 0)), int(x.get("step_index", 0)))
            )
            synth_edges = []
            for idx in range(len(nodes_list) - 1):
                src_n = nodes_list[idx]
                tgt_n = nodes_list[idx + 1]
                src_id = str(src_n.get("node_id") or src_n.get("id"))
                tgt_id = str(tgt_n.get("node_id") or tgt_n.get("id"))
                e_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{session_id}:{src_id}->{tgt_id}"))
                is_taint = bool(src_n.get("is_tainted") or tgt_n.get("is_tainted"))
                synth_edges.append({
                    "edge_id": e_id,
                    "id": e_id,
                    "session_id": session_id,
                    "workspace_id": target_ws,
                    "source": src_id,
                    "source_node_id": src_id,
                    "target": tgt_id,
                    "target_node_id": tgt_id,
                    "flow_class": "A2A_PROPAGATION" if is_taint else "CONTEXT_INHERITANCE",
                    "detection_tier": "TIER1_ENTITY_VAULT" if is_taint else "TIER0_INTENT_SEAL",
                    "confidence_score": 0.95 if is_taint else 1.0,
                    "edge_type": "CONTROL_FLOW",
                    "lamport_clock": int(tgt_n.get("lamport_clock", idx + 1)),
                    "metadata": {"auto_synthesized": True}
                })
            await SUPABASE_REST_CLIENT.upsert_edges(synth_edges)
            db_graph["edges"] = synth_edges

        RECENT_TELEMETRY_CACHE.hydrate_session(
            target_ws,
            session_id,
            db_graph.get("topology_type", "STAR"),
            db_graph["nodes"],
            db_graph.get("edges", [])
        )"""

    text = text.replace(old_graph, new_graph)

    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    print("forensics.py successfully patched")

patch_forensics()
