"""'수정 후에도 남음'(post_strict) 이 왜 생겼는지 분류한다 — 실제 오탐과 채점 한계를 구분.

usage: python post_still_why.py --truth cve2/truth.json --post <post 분석 출력 폴더> [--cve CVE-...]

eval_cve2.py 의 hit() 은 후보가 (a) 정답 함수 범위 안, (b) 함수 이름 일치, (c) 변경 hunk ±10 중
하나만 맞아도 적중으로 센다. 상류 수정이 릴리스 규모 diff 면 post_ranges 가 파일 대부분을 덮어서
무관한 줄까지 '수정 후에도 남음' 으로 집계된다 (axios CVE-2026-67316 / 101909 이 그 경우).

구분:
  function  : post 쪽 정답 함수 범위 안 → 같은 함수가 수정됐는데도 계속 지적 (실제 오탐 가능성 높음)
  name      : 함수 이름만 일치
  hunk      : 변경 hunk ±10 줄 안에만 걸림 (+ 그 파일의 post 변경 비율이 높으면 채점 한계)
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_cve2 import AC_INJ_CATS, REL, ac_items, hit, norm  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--truth", default=str(Path(__file__).resolve().parent / "cve2" / "truth.json"))
    ap.add_argument("--post", required=True)
    ap.add_argument("--cve", default="")
    a = ap.parse_args()
    truth = json.loads(Path(a.truth).read_text(encoding="utf-8"))
    tmap = {t["cve"]: t for t in truth}
    cat = {t["cve"]: t.get("cat") or "A" for t in truth}
    items = [i for i in ac_items(Path(a.post)) if i["kcat"] in REL.get(cat.get(i["cve"], "A"), REL["A"])]
    want = {x.strip() for x in a.cve.split(",") if x.strip()}
    rows = {}
    for it in items:
        if want and it["cve"] not in want:
            continue
        t = tmap.get(it["cve"])
        if not t:
            continue
        for tf in t["files"]:
            h = hit(it, tf, "post")
            if not h:
                continue
            nlines = max((b for _a, b in (tf.get("post_ranges") or [])), default=0)
            changed = sum(b - a2 + 1 for a2, b in (tf.get("post_ranges") or []))
            rows.setdefault(it["cve"], []).append((h, it["file"], it["lines"], it["fn"], it["sub"], changed, nlines))
    if not rows:
        print("post 에 남은 적중 후보 없음")
        return 0
    for cve, lst in sorted(rows.items()):
        print(f"\n== {cve}  ({tmap[cve]['package']})")
        for h, f, lines, fn, sub, changed, nlines in lst[:12]:
            tag = h
            if h == "hunk" and nlines and changed / max(nlines, 1) > 0.3:
                tag = "hunk(채점한계: post 변경이 파일의 " + f"{100 * changed / nlines:.0f}% )"
            print(f"   {tag:38} {f}:{','.join(map(str, lines))} {fn} [{sub}]")
        if len(lst) > 12:
            print(f"   … {len(lst) - 12}건 더")
    nfun = sum(1 for lst in rows.values() for r in lst if r[0] == "function")
    print(f"\n합계: {sum(len(v) for v in rows.values())}건 중 post 함수 범위 안 {nfun}건 "
          f"(나머지는 이름 일치·hunk 근처 — 채점 한계 가능)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
