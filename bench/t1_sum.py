import json, sys
def walk(x, out):
    if isinstance(x, dict):
        r = x.get("rule")
        if isinstance(r, str) and any(w in r for w in sys.argv[2].split(",")):
            out.add((r, x.get("file"), x.get("line")))
        for v in x.values():
            walk(v, out)
    elif isinstance(x, list):
        for v in x:
            walk(v, out)
out = set()
for f in ("candidates.json", "findings.json"):
    try:
        walk(json.load(open(sys.argv[1] + "/" + f, encoding="utf-8")), out)
    except Exception as e:
        print("  ERR", f, e)
for r in sorted(out, key=str):
    print("  ", *r)
