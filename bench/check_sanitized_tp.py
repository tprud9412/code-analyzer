"""정탐(STRICT) 중 '분석기가 스스로 안전(SANITIZED)이라 판정한 항목' 에만 기대는 건이 있는지 확인.

채점기는 findings 의 verdict 를 보지 않으므로, 분석기가 '살균됨' 이라고 결론 낸 sink 가 정답 위치에
있으면 정탐으로 센다. 그런 건이 있다면 그건 탐지가 아니라 우연이다.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_cve2 import REL, hit  # noqa: E402

truth = {t["cve"]: t for t in json.load(open(Path(__file__).resolve().parent / "cve2" / "truth.json", encoding="utf-8"))}
out = Path(sys.argv[1])
side = sys.argv[2] if len(sys.argv) > 2 else "pre"
cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
finds = json.loads((out / "findings.json").read_text(encoding="utf-8"))

def items():
    for c in cands:
        if c.get("type") != "INJECTION":
            yield {"kind": "cand", "verdict": None, "cve": c.get("repo", "").split("/")[-1], "file": c.get("file"),
                   "lines": [c.get("line") or 0], "fn": c.get("fn") or "", "cat": c.get("type")}
    for f in finds:
        s = f.get("sink") or {}
        yield {"kind": "find", "verdict": f.get("verdict"), "cve": s.get("repo", "").split("/")[-1],
               "file": s.get("file"), "lines": [s.get("line") or 0], "fn": f.get("fn_label") or "", "cat": s.get("cat")}

by = {}
for it in items():
    t = truth.get(it["cve"])
    if not t:
        continue
    allowed = REL.get(t.get("cat") or "A", REL["A"]) | {"AUTHZ", "MASS_ASSIGN", "CLIENT_STATE", "STATE_SKIP", "STATE_FLOW"}
    if it["cat"] not in allowed and it["kind"] == "find":
        continue
    for tf in t["files"]:
        if hit(it, tf, side):
            by.setdefault(it["cve"], []).append(it["verdict"] or it["kind"])
            break
only_san = [c for c, v in by.items() if v and all(x == "SANITIZED" for x in v)]
print(f"{side}: 정답 위치 적중 CVE {len(by)}건, 그중 SANITIZED 판정에만 기대는 CVE: {only_san or '없음'}")
san_any = {c: v.count("SANITIZED") for c, v in by.items() if "SANITIZED" in v}
print(f"  SANITIZED 적중이 섞인 CVE: {san_any or '없음'}")
