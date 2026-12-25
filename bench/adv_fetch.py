"""GitHub 보안 권고(검토된 것)를 생태계별로 통째로 받아 둔다. 조회만 한다.

usage: python adv_fetch.py <받을 폴더> [--since 2022-01-01] [--eco pip,npm,go,composer,maven,rubygems,nuget]

권고 API 는 낱말 검색이 없다. 분야별 세트(웹3, AI 서비스)를 고르려면 목록을 받아 두고 안에서 찾아야 한다
(다음 단계: domain_build.py). 고르는 데 필요한 것만 남겨 <폴더>/<생태계>.json 에 쓴다.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

NEXT = re.compile(r'<https://api\.github\.com([^>]+)>;\s*rel="next"')


def page(path: str):
    """한 쪽 → (권고 목록, 다음 쪽 주소)"""
    for wait in (2, 10, 60):
        r = subprocess.run(["gh", "api", "-i", path], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode == 0:
            head, _, body = r.stdout.replace("\r\n", "\n").partition("\n\n")
            m = NEXT.search(head)
            return json.loads(body), (m.group(1) if m else None)
        time.sleep(wait)
    raise SystemExit(f"조회 실패: {path}\n{r.stderr[:300]}")


def slim(a: dict) -> dict:
    return {"ghsa": a["ghsa_id"], "cve": a.get("cve_id"), "severity": a.get("severity"), "published": (a.get("published_at") or "")[:10],
            "withdrawn": bool(a.get("withdrawn_at")), "cwes": [c["cwe_id"] for c in a.get("cwes") or []], "summary": a.get("summary") or "",
            "description": (a.get("description") or "")[:4000], "references": a.get("references") or [], "source": a.get("source_code_location") or "",
            "packages": sorted({(v.get("package") or {}).get("name") or "" for v in a.get("vulnerabilities") or []})}


def one(eco: str, since: str, out: Path) -> str:
    path, rows, t0 = f"/advisories?type=reviewed&ecosystem={eco}&per_page=100&published=%3E{since}", [], time.time()
    while path:
        arr, path = page(path)
        rows += [slim(a) for a in arr]
    (out / f"{eco}.json").write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    return f"{eco}: 권고 {len(rows)}건 ({time.time() - t0:.0f}초)"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--since", default="2022-01-01")
    ap.add_argument("--eco", default="pip,npm,go,composer,maven,rubygems,nuget")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(4) as ex:
        for line in ex.map(lambda e: one(e, a.since, out), a.eco.split(",")):
            print(line, flush=True)


if __name__ == "__main__":
    main()
