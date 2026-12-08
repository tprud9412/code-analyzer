"""후보 권고의 저장소 크기·언어 조회 (조회만) → cve2/sized.json"""
import json, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

cand = json.load(open("cve2/cand.json", encoding="utf-8"))


def info(repo):
    r = subprocess.run(["gh", "api", f"/repos/{repo}", "--jq", "{size: .size, lang: .language, archived: .archived}"],
                       capture_output=True, text=True, encoding="utf-8")
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None


repos = sorted({c["commits"][0][0] for c in cand})
with ThreadPoolExecutor(6) as ex:
    meta = dict(zip(repos, ex.map(info, repos)))
for c in cand:
    c["repo"] = c["commits"][0][0]
    c["repo_info"] = meta.get(c["repo"])
Path("cve2/sized.json").write_text(json.dumps(cand, ensure_ascii=False, indent=1), encoding="utf-8")
for c in sorted(cand, key=lambda x: (x["cat"], x["eco"])):
    ri = c["repo_info"] or {}
    print(c["cat"][:2], c["eco"], c["cve"], c["repo"], ri.get("lang"), ri.get("size"), len(c["commits"]), c["summary"][:70])
