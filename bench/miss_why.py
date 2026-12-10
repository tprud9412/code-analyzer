"""미탐 CVE 를 '정답 위치를 아예 못 짚었는지' vs '짚었지만 채점 범주에서 빠졌는지' 로 나눈다.

usage: python miss_why.py --pre <pre 분석 출력 폴더> [--json <eval_cve2 결과 json>]

eval_cve2.py 는 정답표의 cat(A/B/C)에 따라 인정 범주를 제한한다 (REL). 그래서 우리가 정답 함수를
정확히 짚었는데도 범주가 달라(예: 정답 cat=A 인데 우리 후보는 SSRF) 채점에서 제외되는 경우가 있다.
그건 분석기 실패가 아니라 벤치의 분류 불일치이므로 구분해서 봐야 한다.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_cve2 import REL, ac_items, hit  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--truth", default=str(Path(__file__).resolve().parent / "cve2" / "truth.json"))
    ap.add_argument("--pre", required=True)
    ap.add_argument("--json", help="eval_cve2 --json 결과 (미탐 목록을 여기서 가져온다)")
    a = ap.parse_args()
    truth = json.loads(Path(a.truth).read_text(encoding="utf-8"))
    tmap = {t["cve"]: t for t in truth}
    cat = {t["cve"]: t.get("cat") or "A" for t in truth}
    misses = None
    if a.json:
        res = json.loads(Path(a.json).read_text(encoding="utf-8"))
        misses = {r["cve"] for r in res["rows"] if not r["tp_strict"]}
    items = ac_items(Path(a.pre))            # 범주 필터 전 전체
    out = {}
    for it in items:
        cve = it["cve"]
        if misses is not None and cve not in misses:
            continue
        t = tmap.get(cve)
        if not t:
            continue
        allowed = REL.get(cat.get(cve, "A"), REL["A"])
        for tf in t["files"]:
            h = hit(it, tf, "pre")
            if not h:
                continue
            ok = it["kcat"] in allowed
            out.setdefault(cve, []).append((ok, h, it["kcat"], it["file"], it["lines"], it["fn"]))
            break
    if not out:
        print("미탐 CVE 중 정답 위치를 짚은 후보가 없다")
        return 0
    blocked = []
    for cve, lst in sorted(out.items()):
        inrel = [x for x in lst if x[0]]
        offrel = [x for x in lst if not x[0]]
        tag = "범주 제외" if offrel and not inrel else "기타"
        if tag == "범주 제외":
            blocked.append(cve)
        print(f"\n== {cve}  정답 cat={cat.get(cve)} 인정범주={sorted(REL.get(cat.get(cve, 'A'), REL['A']))}  [{tag}]")
        for ok, h, kc, f, lines, fn in lst[:6]:
            print(f"   {'인정' if ok else '제외'} {h:8} cat={kc:9} {f}:{','.join(map(str, lines))} {fn}")
    print(f"\n정답 위치는 짚었지만 범주가 달라 채점 제외된 CVE: {len(blocked)}건 — {' '.join(blocked) or '없음'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
