import os

path = os.path.abspath('apps/causant-cloud/main.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

old_code = """import sys, os
_curr_dir = os.path.dirname(os.path.abspath(__file__))
if _curr_dir not in sys.path:
    sys.path.insert(0, _curr_dir)
_core_src = os.path.abspath(os.path.join(_curr_dir, "../../packages/causant-core/src"))
if _core_src not in sys.path:
    sys.path.insert(0, _core_src)

import uvicorn"""

new_code = """import sys, os
_curr_dir = os.path.dirname(os.path.abspath(__file__))
if _curr_dir not in sys.path:
    sys.path.insert(0, _curr_dir)
_core_src = os.path.abspath(os.path.join(_curr_dir, "../../packages/causant-core/src"))
if _core_src not in sys.path:
    sys.path.insert(0, _core_src)

from dotenv import load_dotenv
load_dotenv(os.path.join(_curr_dir, ".env"))

import uvicorn"""

assert old_code in text, "old_code not found in main.py"
text = text.replace(old_code, new_code)
with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print("Successfully patched dotenv into main.py")

