import os

path = os.path.abspath('apps/causant-cloud/src/core/supabase_client.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

old_code = """                rec = {
                    "edge_id": edge_uuid,
                    "id": edge_uuid,
                    "session_id": sess_uuid,
                    "workspace_id": ws_uuid,
                    "source_node_id": source_uuid,
                    "target_node_id": target_uuid,
                    "edge_type": str(e.get("edge_type", "CONTROL_FLOW")),
                    "flow_class": str(e.get("flow_class", "CONTEXT_INHERITANCE")),
                    "detection_tier": str(e.get("detection_tier") or "HEURISTIC_OVERRIDE"),
                    "confidence_score": float(e.get("confidence_score", 1.0)),
                    "lamport_clock": int(e.get("lamport_clock", 0)),
                    "metadata": e.get("metadata", {}) if isinstance(e.get("metadata"), (dict, list)) else {}
                }"""

new_code = """                VALID_FLOW_CLASSES = {"EXPLICIT_LCS", "SEMANTIC_PARAPHRASE", "CANARY_LEAK", "INDIRECT_INFLUENCE", "CONTEXT_INHERITANCE"}
                VALID_DETECTION_TIERS = {"TIER1_CANARY", "TIER2_ONNX", "TIER3_MINILM", "TIER4_CAUSAL_LLM", "HEURISTIC_OVERRIDE"}

                raw_flow = str(e.get("flow_class", "CONTEXT_INHERITANCE")).upper()
                flow_class = raw_flow if raw_flow in VALID_FLOW_CLASSES else "CONTEXT_INHERITANCE"

                raw_tier = str(e.get("detection_tier") or "HEURISTIC_OVERRIDE").upper()
                detection_tier = raw_tier if raw_tier in VALID_DETECTION_TIERS else "HEURISTIC_OVERRIDE"

                meta = e.get("metadata", {}) if isinstance(e.get("metadata"), (dict, list)) else {}
                if isinstance(meta, dict):
                    if raw_flow not in VALID_FLOW_CLASSES:
                        meta["original_flow_class"] = raw_flow
                    if raw_tier not in VALID_DETECTION_TIERS:
                        meta["original_detection_tier"] = raw_tier

                rec = {
                    "edge_id": edge_uuid,
                    "id": edge_uuid,
                    "session_id": sess_uuid,
                    "workspace_id": ws_uuid,
                    "source_node_id": source_uuid,
                    "target_node_id": target_uuid,
                    "edge_type": str(e.get("edge_type", "CONTROL_FLOW")),
                    "flow_class": flow_class,
                    "detection_tier": detection_tier,
                    "confidence_score": float(e.get("confidence_score", 1.0)),
                    "lamport_clock": int(e.get("lamport_clock", 0)),
                    "metadata": meta
                }"""

assert old_code in text, "old_code not found in supabase_client.py"
text = text.replace(old_code, new_code)
with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print("Successfully patched supabase_client.py edge sanitization")
