import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv.pop(1)); OUT = sys.argv.pop(1)
import review_pack as RP, find_sinks as FS
B = Path("H:/업무자료/code-analyzer/bench"); out = []
for st in sys.argv[1:]:
    for t in json.loads((B/st/"truth.json").read_text(encoding="utf-8")):
        root = Path(f"H:/ca-bench/{st}/pre/grp/{t['cve']}")
        if not root.exists(): continue
        src = RP.Src(root); calls = RP.Calls(src)
        files = {f["path"]: f for f in t["files"] if f.get("primary")}
        for r in FS.scan(root, {}):
            v, note, info = RP.refine_piece(src, r["file"], r["line"], r["piece"])
            if v == "external" and RP.fixed_by_callers(calls, src, r["file"], r["line"], info): v = "fixed"
            f = files.get(r["file"])
            near = bool(f and any(a - 5 <= r["line"] <= b + 5 for a, b in f.get("pre_ranges") or []))
            out.append({"set": st, "cve": t["cve"], "file": r["file"], "line": r["line"], "cat": r["cat"], "where": r["where"], "piece": r["piece"], "code": r["code"][:200], "lang": r["lang"], "v": v, "note": note, "near": near})
Path(OUT).write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
print(len(out))
