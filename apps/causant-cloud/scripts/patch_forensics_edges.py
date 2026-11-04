import os

path = os.path.abspath('apps/causant-cloud/src/api/v1/forensics.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

old_part = """        e_copy = dict(e)
        e_copy["label"] = label
        e_copy["edge_type"] = edge_type
        final_edges.append(e_copy)"""

new_part = """        e_copy = dict(e)
        e_copy["source"] = src
        e_copy["source_node_id"] = src
        e_copy["target"] = tgt
        e_copy["target_node_id"] = tgt
        e_copy["label"] = label
        e_copy["edge_type"] = edge_type
        final_edges.append(e_copy)"""

assert old_part in text, "old_part not found"
text = text.replace(old_part, new_part)
with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print("Successfully patched forensics.py edge source/target normalization")

