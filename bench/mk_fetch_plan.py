"""truth.json 에서 cve2_fetch.py 용 fetch_plan.json 재생성 (gh API 호출 없음)."""
import json, os, re, sys
from pathlib import Path

truth = json.load(open(Path(__file__).resolve().parent / "cve2" / "truth.json", encoding="utf-8"))
out = Path(os.environ.get("CVE2_DIR") or Path(os.environ["CA_BENCH"]) / "cve2")
out.mkdir(parents=True, exist_ok=True)
plan, skip = [], []
for t in truth:
    m = re.search(r"github\.com/([^/]+/[^/]+?)(?:\.git)?/?$", (t.get("repo_url") or "").strip())
    if not (m and t.get("pre_sha") and t.get("post_sha")):
        skip.append(t.get("cve")); continue
    plan.append({"cve": t["cve"], "repo": m.group(1), "pre": t["pre_sha"], "post": t["post_sha"]})
(out / "fetch_plan.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")
print(f"fetch_plan.json {len(plan)}건 → {out/'fetch_plan.json'}")
if skip:
    print("제외(정보 부족):", " ".join(x for x in skip if x))
