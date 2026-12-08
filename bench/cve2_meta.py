"""cve2 선택 CVE 의 수정 커밋 메타(부모 sha, 변경 파일/패치) 조회 (조회만) → cve2/meta.json, cve2/fetch_plan.json, cve2/annot.json"""
import json, re, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

D = Path("cve2")
PICKS = {
    "A": """CVE-2026-55548 CVE-2026-55547 CVE-2026-55545 CVE-2026-59955 CVE-2026-59954 CVE-2026-57300 CVE-2026-57299
            CVE-2026-57294 CVE-2026-57291 CVE-2026-57286 CVE-2026-57285 CVE-2026-56091 CVE-2026-111764 CVE-2026-85058
            CVE-2026-40995 CVE-2026-77318 CVE-2026-69139 CVE-2026-69138 CVE-2026-116677 CVE-2026-123816 CVE-2026-107728
            CVE-2026-61442 CVE-2026-61440 CVE-2026-61435 CVE-2026-43976 CVE-2026-77244 CVE-2026-77243 CVE-2026-55485
            CVE-2026-114135 CVE-2026-111058 CVE-2026-107841 CVE-2026-116684 CVE-2026-57176 CVE-2026-57178""",
    "B": """CVE-2026-104848 CVE-2026-104849 CVE-2026-102992 CVE-2026-53609 CVE-2026-71553 CVE-2026-54335 CVE-2026-49252
            CVE-2026-48713 CVE-2026-48714 CVE-2026-45302 CVE-2026-46510 CVE-2026-55091 CVE-2026-54737 CVE-2026-114142
            CVE-2026-104183 CVE-2026-48170 CVE-2026-8657 CVE-2026-67316 CVE-2026-101909 CVE-2026-118777 CVE-2026-116674
            CVE-2026-54639 CVE-2026-63402""",
    "C": "CVE-2026-54348 CVE-2026-52771 CVE-2026-52763 CVE-2026-75506",
}
PAT = {"A": "AUTH_BYPASS", "B": "PROTO_POLLUTION", "C": "SECOND_ORDER_INJECTION"}
LANG = {"Java": "java", "Kotlin": "kotlin", "Python": "python", "JavaScript": "js", "TypeScript": "ts", "PHP": "php", "Go": "go"}
sized = {c["cve"]: c for c in json.load(open(D / "sized.json", encoding="utf-8"))}


def gh(path):
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8")
    return json.loads(p.stdout) if p.returncode == 0 else None


def one(cve):
    s = sized[cve]
    a = gh(f"/advisories/{s['ghsa']}") or {}
    info = []
    for rp, sha in s["commits"][:4]:
        c = gh(f"/repos/{rp}/commits/{sha}")
        if not c:
            info.append({"repo": rp, "sha": sha, "error": True})
            continue
        info.append({"repo": rp, "sha": c["sha"], "parents": [p["sha"] for p in c["parents"]], "msg": c["commit"]["message"][:300],
                     "files": [{"filename": f["filename"], "status": f["status"], "additions": f["additions"],
                                "deletions": f["deletions"], "patch": f.get("patch", "")} for f in c.get("files", [])]})
    return {"cve": cve, "ghsa": s["ghsa"], "cwe": s["cwe"], "ecosystem": s["eco"], "package": s["package"],
            "summary": s["summary"], "description": (a.get("description") or "")[:3000], "commits": info}


cves = [(k, c) for k, v in PICKS.items() for c in v.split()]
with ThreadPoolExecutor(6) as ex:
    metas = list(ex.map(lambda kc: one(kc[1]), cves))
(D / "meta.json").write_text(json.dumps(metas, ensure_ascii=False, indent=1), encoding="utf-8")
SRC = re.compile(r"\.(java|kt|py|js|jsx|ts|tsx|mjs|cjs|php|go)$")
plan, annot = [], {}
for (k, cve), m in zip(cves, metas):
    ok = [c for c in m["commits"] if not c.get("error") and c.get("parents")]
    if not ok:
        print("SKIP no commit", cve)
        continue
    # 소스 파일을 가장 많이 고친 커밋을 대표로 (문서/버전 커밋 제외)
    c = max(ok, key=lambda c: sum(1 for f in c["files"] if SRC.search(f["filename"])))
    if not any(SRC.search(f["filename"]) for f in c["files"]):
        print("SKIP no source change", cve)
        continue
    plan.append({"cve": cve, "repo": c["repo"], "post": c["sha"], "pre": c["parents"][0], "cat": k})
    lang = LANG.get((sized[cve].get("repo_info") or {}).get("lang"), "js" if m["ecosystem"] == "npm" else "python")
    annot[cve] = {"lang": lang, "pat": [PAT[k]], "prim": ".", "s": m["summary"][:200], "cat": k}
(D / "fetch_plan.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")
(D / "annot.json").write_text(json.dumps(annot, ensure_ascii=False, indent=1), encoding="utf-8")
print("plan", len(plan), {k: sum(1 for p in plan if p["cat"] == k) for k in PAT})
