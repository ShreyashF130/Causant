import os
path = os.path.abspath('apps/causant-cloud/main.py')
with open(path, 'r', encoding='utf-8') as f:
    text = f.read().replace('\r\n', '\n')

old = 'uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=is_dev, workers=1 if is_dev else 4)'
new = 'uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=is_dev, reload_dirs=[_curr_dir])'
assert old in text
text = text.replace(old, new)
with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
print('Patched main.py reload_dirs successfully')
