"""정제 단계가 정답 자리를 버리지 않는지: 정답 줄 근처의 find_sinks 자리마다 정제 판정을 본다."""
import json, sys
from pathlib import Path
sys.path.insert(0, "H:/업무자료/code-analyzer/skills")
import review_pack as RP, find_sinks as FS
B = Path("H:/업무자료/code-analyzer/bench"); tot = {"목록": 0}; lost = []; near = {}
for st, pfx, tag in [("cve3","c3","d75"),("cve4","c4","d75"),("cve5","c5","d72"),("cve6","c6","d74")]:
    for t in json.loads((B/st/"truth.json").read_text(encoding="utf-8")):
        root = Path(f"H:/ca-bench/{st}/pre/grp/{t['cve']}")
        if not root.exists(): continue
        src = RP.Src(root); calls = RP.Calls(src)
        files = {f["path"]: f for f in t["files"] if f.get("primary")}
        for r in FS.scan(root, {}):
            v, note, info = RP.refine_piece(src, r["file"], r["line"], r["piece"])
            if v == "external" and RP.fixed_by_callers(calls, src, r["file"], r["line"], info): v = "fixed"
            tot["목록"] += 1; tot[v] = tot.get(v, 0) + 1
            f = files.get(r["file"])
            if f and any(a - 5 <= r["line"] <= b + 5 for a, b in f.get("pre_ranges") or []):
                near[v] = near.get(v, 0) + 1
                if v in ("const", "fixed"): lost.append((t["cve"], r["file"][-40:], r["line"], r["cat"], r["piece"][:40], v, note[:100]))
    print(st, tot, "정답 근처", near, flush=True)
for x in lost: print("  버림:", x)
