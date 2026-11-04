import os
path = os.path.abspath('apps/causant-cloud/src/api/v1/forensics.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

old_p1 = """        return {
            "session_id": session_id,
            "topology_type": enriched.get("topology_type", cached_graph.get("topology_type", "STAR")),
            "nodes": enriched["nodes"],
            "edges": enriched["edges"],
            "smcp_tool_manifests": cached_graph.get("smcp_tool_manifests", [])
        }"""

new_p1 = """        return {
            "session_id": session_id,
            "source_repo": cached_graph.get("source_repo", "causant-sdk"),
            "verdict": cached_graph.get("verdict", "ALLOW"),
            "session_taint": cached_graph.get("session_taint", "CLEAN"),
            "topology_type": enriched.get("topology_type", cached_graph.get("topology_type", "STAR")),
            "nodes": enriched["nodes"],
            "edges": enriched["edges"],
            "smcp_tool_manifests": cached_graph.get("smcp_tool_manifests", [])
        }"""

old_p2 = """        return {
            "session_id": session_id,
            "topology_type": enriched.get("topology_type", db_graph.get("topology_type", "STAR")),
            "nodes": enriched["nodes"],
            "edges": enriched["edges"],
            "smcp_tool_manifests": []
        }"""

new_p2 = """        return {
            "session_id": session_id,
            "source_repo": db_graph.get("source_repo", "causant-sdk"),
            "verdict": db_graph.get("verdict", "ALLOW"),
            "session_taint": db_graph.get("session_taint", "CLEAN"),
            "topology_type": enriched.get("topology_type", db_graph.get("topology_type", "STAR")),
            "nodes": enriched["nodes"],
            "edges": enriched["edges"],
            "smcp_tool_manifests": []
        }"""

assert old_p1 in text, 'old_p1 not found'
assert old_p2 in text, 'old_p2 not found'
text = text.replace(old_p1, new_p1, 1).replace(old_p2, new_p2, 1)

with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print('Successfully patched session metadata into forensics responses!')
