"""새 CVE 벤치마크(cve2) 후보 수집: GitHub Advisory REST 조회만.
  A 인증/인가 우회 (maven, pip)       CWE-287/288/289/290/294/306/639/647/862/863/1390
  B 프로토타입 오염 (npm)             CWE-1321
  C 2차(저장형) 인젝션 (전 생태계)     CWE-89/77/78/94/917/1336 + 설명에 second-order/stored/persist
수정 커밋 링크(github.com/<repo>/commit/<sha>)가 있는 권고만 남긴다."""
import json, re, subprocess, sys
from pathlib import Path

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)
COMMIT = re.compile(r"github\.com/([^/\s]+/[^/\s]+)/(?:pull/\d+/)?commits?/([0-9a-f]{7,40})")
SECOND = re.compile(r"(?i)second[- ]order|stored (?:sql|command|code|template|el|ognl|spel)|persist\w* (?:payload|input)|"
                    r"(?:saved|stored) (?:in|to) the database .{0,80}(?:later|subsequently|when)|later (?:used|executed|concatenated)")


def gh(path):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        print("err", path, r.stderr[:160], flush=True)
        return None
    return json.loads(r.stdout)


def pull(eco, cwes, pages=6, since="2024-01-01"):
    res = []
    for page in range(1, pages + 1):
        arr = gh(f"/advisories?type=reviewed&ecosystem={eco}&cwes={cwes}&per_page=100&page={page}&published=>{since}")
        if not arr:
            break
        res += arr
        if len(arr) < 100:
            break
    return res


def commits(a):
    out = []
    for u in a.get("references") or []:
        m = COMMIT.search(u)
        if m and (m.group(1), m.group(2)) not in out:
            out.append((m.group(1), m.group(2)))
    return out


def row(cat, a):
    return {"cat": cat, "ghsa": a["ghsa_id"], "cve": a.get("cve_id"), "published": a.get("published_at", "")[:10],
            "eco": (a.get("vulnerabilities") or [{}])[0].get("package", {}).get("ecosystem"),
            "package": (a.get("vulnerabilities") or [{}])[0].get("package", {}).get("name"),
            "cwe": [c["cwe_id"] for c in a.get("cwes") or []], "severity": a.get("severity"),
            "summary": a.get("summary", ""), "commits": commits(a)}


rows = {}
for eco in ("maven", "pip"):
    for a in pull(eco, "287,288,289,290,294,306,639,647,862,863,1390"):
        rows.setdefault(a["ghsa_id"], row("A_authbypass", a))
for a in pull("npm", "1321", pages=4):
    rows.setdefault(a["ghsa_id"], row("B_protopollution", a))
for eco in ("maven", "pip", "npm", "composer"):
    for a in pull(eco, "89,77,78,94,917,1336", pages=6):
        if SECOND.search((a.get("summary") or "") + " " + (a.get("description") or "")):
            rows.setdefault(a["ghsa_id"], row("C_secondorder", a))
allr = list(rows.values())
(OUT / "all.json").write_text(json.dumps(allr, ensure_ascii=False, indent=1), encoding="utf-8")
withc = [r for r in allr if r["commits"] and r["cve"]]
(OUT / "cand.json").write_text(json.dumps(withc, ensure_ascii=False, indent=1), encoding="utf-8")
from collections import Counter
print("total", len(allr), "with commit+cve", len(withc))
print(Counter((r["cat"], r["eco"]) for r in withc))
