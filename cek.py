import json
from collections import Counter

with open(r"C:\ARTEX-lite\workspace\live-report.json", encoding="utf-8") as f:
    data = json.load(f)

errors = []
def walk(obj):
    if isinstance(obj, dict):
        if obj.get("status") == "error" or "error" in obj:
            msg = str(obj.get("error") or obj.get("message") or obj.get("detail") or obj)
            if not msg.startswith("{'id':"):
                errors.append(msg[:120])
        for v in obj.values():
            walk(v)
    elif isinstance(obj, list):
        for i in obj:
            walk(i)

walk(data)
for msg, count in Counter(errors).most_common():
    print(f"{count:3d}x  {msg}")
