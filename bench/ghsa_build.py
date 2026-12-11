"""GitHub Security Advisory 에서 유형별 최신 권고를 골라 벤치 세트(meta/fetch_plan/annot)를 만든다. 조회만 한다.

usage: python ghsa_build.py <세트 폴더> [--per 6] [--since 2025-06-01] [--eco maven,composer,go] [--exclude <truth.json> ...]

cve2 는 인증 우회·프로토타입 오염·2차 인젝션만 다룬다. 규칙을 그 61건에 맞춰 다듬다 보면 과적합이 생기므로,
규칙이 한 번도 본 적 없는 권고(다른 유형 포함)로 정탐·노이즈를 따로 재기 위한 세트다.

  A 인증/인가 우회      B 프로토타입 오염     D 경로 조작          E SSRF
  F XSS                G 역직렬화            H 명령/코드/템플릿 실행   I SQL 인젝션      J XXE·오픈 리다이렉트

고르는 기준: 검토된 권고 + CVE 번호 + 수정 커밋 링크, 저장소 크기 200MB 이하, 지원 언어,
수정 커밋이 테스트가 아닌 소스 파일을 1~12개 고침 (대형 리팩터링 제외), 저장소당 1건, 최신순.
다음 단계: cve2_fetch.py (CVE2_DIR=<세트 폴더>) → cve2_truth_build.py (CVE_SET_DIR=<세트 폴더>).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CATS = {
    "A": ("AUTH_BYPASS", "287,288,290,306,639,862,863", ("maven", "pip", "npm", "composer", "go")),
    "B": ("PROTO_POLLUTION", "1321", ("npm",)),
    "D": ("PATH_TRAVERSAL", "22,23,73", ("maven", "pip", "npm", "composer", "go")),
    "E": ("SSRF", "918", ("maven", "pip", "npm", "composer", "go")),
    "F": ("XSS", "79", ("maven", "pip", "npm", "composer")),
    "G": ("DESERIALIZATION", "502", ("maven", "pip", "npm", "composer")),
    "H": ("CODE_EXEC", "77,78,94,95,1336", ("maven", "pip", "npm", "composer", "go")),
    "I": ("SQL_INJECTION", "89", ("maven", "pip", "npm", "composer", "go")),
    "J": ("XXE_REDIRECT", "611,601", ("maven", "pip", "npm", "composer")),
}
COMMIT = re.compile(r"github\.com/([^/\s]+/[^/\s]+)/(?:pull/\d+/)?commits?/([0-9a-f]{7,40})")
SRC = re.compile(r"\.(java|kt|py|js|jsx|ts|tsx|mjs|cjs|php|go)$")
NOISE = re.compile(r"(?i)(^|/)(tests?|spec|specs|__tests__|testing|e2e|docs?|fixtures?|examples?|dist|\.github)(/|$)|"
                   r"(Test|Tests|IT|Spec)\.(java|kt)$|\.(test|spec)\.[jt]sx?$|(^|/)test_[^/]*\.py$|_test\.(py|go)$|Test\.php$|\.min\.js$")
LANG = {"Java": "java", "Kotlin": "kotlin", "Python": "python", "JavaScript": "js", "TypeScript": "ts", "PHP": "php", "Go": "go"}


def gh(path: str):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--per", type=int, default=6)
    ap.add_argument("--since", default="2025-06-01")
    ap.add_argument("--exclude", nargs="*", default=[])
    ap.add_argument("--eco", default="", help="이 생태계만 (쉼표 구분: maven,composer,go,npm,pip) — 언어별 세트를 만들 때")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    skip_cve, skip_repo = set(), set()
    for p in a.exclude:
        for t in json.loads(Path(p).read_text(encoding="utf-8")):
            skip_cve.add(t.get("cve"))
            skip_repo.add((t.get("repo_url") or "").lower().rstrip("/").replace(".git", "").replace("https://github.com/", ""))

    picks, metas, annot, plan = [], [], {}, []
    used_repo = set(skip_repo)
    for cat, (pat, cwes, ecos) in CATS.items():
        rows = {}
        only = {x.strip() for x in a.eco.split(",") if x.strip()}
        for eco in (e for e in ecos if not only or e in only):
            arr = gh(f"/advisories?type=reviewed&ecosystem={eco}&cwes={cwes}&per_page=100&published=>{a.since}") or []
            for adv in arr:
                cm = []
                for u in adv.get("references") or []:
                    m = COMMIT.search(u)
                    if m and (m.group(1), m.group(2)) not in cm:
                        cm.append((m.group(1), m.group(2)))
                if adv.get("cve_id") and cm and adv["cve_id"] not in skip_cve and len(cm) <= 2:
                    rows.setdefault(adv["ghsa_id"], {"adv": adv, "commits": cm, "eco": eco})
        cand = sorted(rows.values(), key=lambda r: r["adv"].get("published_at") or "", reverse=True)
        got = 0
        per_eco: dict = {}
        for r in cand:
            if got >= a.per:
                break
            adv = r["adv"]
            repo, sha = r["commits"][0]
            if repo.lower() in used_repo or per_eco.get(r["eco"], 0) >= max(2, a.per // 2):
                continue
            info = gh(f"/repos/{repo}")
            if not info or (info.get("size") or 0) > 200000 or info.get("language") not in LANG:
                continue
            c = gh(f"/repos/{repo}/commits/{sha}")
            if not c or not c.get("parents"):
                continue
            files = c.get("files") or []
            src = [f for f in files if SRC.search(f["filename"]) and not NOISE.search(f["filename"])]
            if not (1 <= len(src) <= 12) or len(files) > 40:
                continue
            cve = adv["cve_id"]
            used_repo.add(repo.lower())
            per_eco[r["eco"]] = per_eco.get(r["eco"], 0) + 1
            got += 1
            metas.append({"cve": cve, "ghsa": adv["ghsa_id"], "cwe": [x["cwe_id"] for x in adv.get("cwes") or []],
                          "ecosystem": r["eco"], "package": ((adv.get("vulnerabilities") or [{}])[0].get("package") or {}).get("name"),
                          "summary": adv.get("summary", ""), "description": (adv.get("description") or "")[:3000],
                          "commits": [{"repo": repo, "sha": c["sha"], "parents": [p["sha"] for p in c["parents"]],
                                       "msg": c["commit"]["message"][:300],
                                       "files": [{"filename": f["filename"], "status": f["status"], "additions": f["additions"],
                                                  "deletions": f["deletions"], "patch": f.get("patch", "")} for f in files]}]})
            plan.append({"cve": cve, "repo": repo, "post": c["sha"], "pre": c["parents"][0]["sha"], "cat": cat})
            annot[cve] = {"lang": LANG[info["language"]], "pat": [pat], "prim": ".", "s": adv.get("summary", "")[:200], "cat": cat}
            print(f"{cat} {r['eco']:8} {cve:16} {repo:45} {info['language']:10} src={len(src)} {adv.get('summary', '')[:60]}", flush=True)
        print(f"== {cat} {pat}: {got}건 (후보 {len(cand)})", flush=True)
    (out / "meta.json").write_text(json.dumps(metas, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "fetch_plan.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")
    (out / "annot.json").write_text(json.dumps(annot, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"총 {len(plan)}건 → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
