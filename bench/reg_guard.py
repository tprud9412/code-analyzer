"""두 cve2 채점 결과(c2_<tag>.json)를 비교해 회귀를 막는다.

usage: python reg_guard.py <기준 json> <개발 json> [--candidates <기준 out> <개발 out>]

종료 코드 1 = 회귀 있음 (기준에서 STRICT 로 잡던 CVE 를 놓쳤거나, 수정 후(post)에도 남는 건이 늘었거나,
정답 위치 적중률이 떨어졌을 때). CI/반복 개발에서 이 코드를 보고 되돌릴지 판단한다.

eval_cve2.py 가 --json 으로 쓰는 구조를 읽는다: {"rows": [...], "precision": {...}}
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def load(p: Path) -> dict:
    return json.loads(p.read_text(encoding="utf-8"))


def rows_by_cve(res: dict) -> dict:
    return {r["cve"]: r for r in res.get("rows", [])}


def pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.1f}%)" if b else f"{a}/0"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("dev")
    ap.add_argument("--allow-lost", default="", help="의도적으로 포기한 CVE (쉼표 구분) — 이유를 커밋 메시지에 남긴다")
    ap.add_argument("--allow-still", default="",
                    help="수정 후에도 지적되는 게 맞는 CVE (쉼표 구분). 상류가 결함을 고치지 않고 우회·deprecated 처리한 경우 "
                         "post 에도 남는 것이 정상이다 — 반드시 근거를 커밋 메시지에 남긴다")
    a = ap.parse_args()
    base, dev = load(Path(a.base)), load(Path(a.dev))
    B, D = rows_by_cve(base), rows_by_cve(dev)
    allow = {x.strip() for x in a.allow_lost.split(",") if x.strip()}
    allow_still = {x.strip() for x in a.allow_still.split(",") if x.strip()}

    common = [c for c in B if c in D]
    only_base = sorted(set(B) - set(D))
    if only_base:
        print(f"! 개발본 결과에 없는 CVE {len(only_base)}건 (분석 안 돌았거나 실패): {' '.join(only_base[:10])}")

    lost = [c for c in common if B[c]["tp_strict"] and not D[c]["tp_strict"]]
    gained = [c for c in common if not B[c]["tp_strict"] and D[c]["tp_strict"]]
    lost_loose = [c for c in common if B[c]["tp_loose"] and not D[c]["tp_loose"]]
    # 수정 후에도 남는 건(오탐 성격): 늘면 회귀
    still_b = sum(1 for c in common if B[c].get("post_strict"))
    still_d = sum(1 for c in common if D[c].get("post_strict"))
    new_still = [c for c in common if D[c].get("post_strict") and not B[c].get("post_strict")]

    sb, sd = sum(B[c]["tp_strict"] for c in common), sum(D[c]["tp_strict"] for c in common)
    print(f"공통 {len(common)}건 — STRICT 기준 {sb} → 개발 {sd} ({sd - sb:+d})")
    print(f"  새로 잡음 {len(gained)}건: {' '.join(gained) or '-'}")
    print(f"  놓침      {len(lost)}건: {' '.join(lost) or '-'}")
    if lost_loose:
        print(f"  loose 기준도 놓침 {len(lost_loose)}건: {' '.join(lost_loose)}")
    print(f"  수정 후에도 남음(오탐 성격) {still_b} → {still_d}" + (f" / 새로 생김: {' '.join(new_still)}" if new_still else ""))

    PB, PD = base.get("precision", {}), dev.get("precision", {})
    for k, label in (("in_truth_loc", "정답 함수/hunk 적중"), ("in_truth_file", "정답 파일 적중")):
        tb, td = PB.get("ac_total", 0), PD.get("ac_total", 0)
        rb = PB.get(k, 0) / tb if tb else 0
        rd = PD.get(k, 0) / td if td else 0
        print(f"  {label}: {pct(PB.get(k, 0), tb)} → {pct(PD.get(k, 0), td)} ({100 * (rd - rb):+.1f}%p)")
    noise_b = PB.get("ac_total", 0) - PB.get("in_truth_file", 0)
    noise_d = PD.get("ac_total", 0) - PD.get("in_truth_file", 0)
    print(f"  정답 파일 밖 후보(노이즈): {noise_b} → {noise_d} ({noise_d - noise_b:+d})")

    bad = [c for c in lost if c not in allow]
    fail = []
    if bad:
        fail.append(f"STRICT 회귀 {len(bad)}건: {' '.join(bad)}")
    if [c for c in lost_loose if c not in allow]:
        fail.append(f"loose 회귀 {len([c for c in lost_loose if c not in allow])}건")
    unexpected_still = [c for c in new_still if c not in allow_still]
    if unexpected_still:
        fail.append(f"수정 후에도 남는 건이 새로 {len(unexpected_still)}건 생김: {' '.join(unexpected_still)}")
    if fail:
        print("\n회귀 발견 — 되돌리거나 원인을 고쳐야 한다:")
        for f in fail:
            print(f"  - {f}")
        return 1
    print("\n회귀 없음" + (f" (의도적 포기 {len(allow & set(lost))}건 제외)" if allow & set(lost) else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
