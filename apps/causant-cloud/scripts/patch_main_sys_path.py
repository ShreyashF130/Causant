import os

path = os.path.abspath('apps/causant-cloud/main.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

marker = """# apps/causant-cloud/main.py

import os
import uvicorn"""

replacement = """# apps/causant-cloud/main.py

import sys, os
_curr_dir = os.path.dirname(os.path.abspath(__file__))
if _curr_dir not in sys.path:
    sys.path.insert(0, _curr_dir)
_core_src = os.path.abspath(os.path.join(_curr_dir, "../../packages/causant-core/src"))
if _core_src not in sys.path:
    sys.path.insert(0, _core_src)

import uvicorn"""

assert marker in text, "marker not found in main.py"
text = text.replace(marker, replacement)
with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print("Successfully patched sys.path into main.py")
