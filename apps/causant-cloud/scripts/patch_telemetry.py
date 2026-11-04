import os

def patch_telemetry():
    path = os.path.abspath('apps/causant-cloud/src/api/v1/telemetry.py')
    with open(path, 'r', encoding='utf-8') as f:
        text = f.read().replace('\r\n', '\n')

    # 1. Update parsed_edges_for_cache
    old_cache = """            parsed_edges_for_cache.append({
                "edge_id": edge_uuid,
                "workspace_id": raw_workspace_uuid,
                "session_id": session_uuid,
                "source": source_uuid,
                "target": target_uuid,"""
    new_cache = """            parsed_edges_for_cache.append({
                "edge_id": edge_uuid,
                "workspace_id": raw_workspace_uuid,
                "session_id": session_uuid,
                "source": source_uuid,
                "source_node_id": source_uuid,
                "target": target_uuid,
                "target_node_id": target_uuid,"""
    text = text.replace(old_cache, new_cache)

    # 2. Add auto-synthesis before pool/REST persistence
    old_persist_start = """    if pool:
        try:
            async with pool.acquire() as conn:
                async with conn.transaction():
                    # 1. Upsert public.telemetry_sessions"""
    new_persist_start = """    # Auto-synthesize directed causal edges if missing
    for sid in sessions_to_register:
        sid_str = str(sid)
        s_nodes = [n for n in (raw_nodes or []) if str(n.get("session_id")) == sid_str]
        s_edges = [e for e in (raw_edges or []) if str(e.get("session_id")) == sid_str]
        if len(s_nodes) >= 2 and len(s_edges) == 0:
            sorted_s_nodes = sorted(
                s_nodes,
                key=lambda x: (int(x.get("lamport_clock", 0)), int(x.get("execution_seq", 0)), int(x.get("step_index", 0)))
            )
            for idx in range(len(sorted_s_nodes) - 1):
                src_n = sorted_s_nodes[idx]
                tgt_n = sorted_s_nodes[idx + 1]
                src_id = str(src_n.get("node_id") or src_n.get("id"))
                tgt_id = str(tgt_n.get("node_id") or tgt_n.get("id"))
                e_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{sid_str}:{src_id}->{tgt_id}"))
                is_taint = bool(src_n.get("is_tainted") or tgt_n.get("is_tainted"))
                flow_cls = "A2A_PROPAGATION" if is_taint else "CONTEXT_INHERITANCE"
                det_tier = "TIER1_ENTITY_VAULT" if is_taint else "TIER0_INTENT_SEAL"
                confidence = 0.95 if is_taint else 1.0

                synth_edge_dict = {
                    "edge_id": e_id,
                    "id": e_id,
                    "session_id": sid_str,
                    "workspace_id": str(raw_workspace_uuid),
                    "source": src_id,
                    "source_node_id": src_id,
                    "target": tgt_id,
                    "target_node_id": tgt_id,
                    "flow_class": flow_cls,
                    "detection_tier": det_tier,
                    "confidence_score": confidence,
                    "edge_type": "CONTROL_FLOW",
                    "lamport_clock": int(tgt_n.get("lamport_clock", idx + 1)),
                    "metadata": {"auto_synthesized": True}
                }
                if raw_edges is not None:
                    raw_edges.append(synth_edge_dict)
                if edges_to_insert is not None:
                    edges_to_insert.append((
                        e_id, str(raw_workspace_uuid), sid_str, src_id, tgt_id,
                        flow_cls, det_tier, confidence, None, None, None, None, None, None, 0.05, json.dumps([])
                    ))

    if pool:
        try:
            async with pool.acquire() as conn:
                async with conn.transaction():
                    # 1. Upsert public.telemetry_sessions"""
    text = text.replace(old_persist_start, new_persist_start)

    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    print("telemetry.py successfully patched")

patch_telemetry()
